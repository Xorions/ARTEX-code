"""Strict scope validation before any sandbox action is executed."""

import fnmatch
import ipaddress
from copy import deepcopy
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Callable

import yaml

from src.agents.state import ActionStatus, Intent


class ScopeConfigurationError(ValueError):
    """Raised when scope configuration is missing, malformed or unauthorized."""


HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

EGRESS_NETWORK_NAME = "artex-egress"
EGRESS_PROXY_SERVICE = "egress-proxy"
EGRESS_PROXY_PORT = 3128
EGRESS_PROXY_URL = f"http://{EGRESS_PROXY_SERVICE}:{EGRESS_PROXY_PORT}"
EGRESS_PROXY_CONFIG_PATH = "/etc/squid/squid.conf"


def validate_http_policy(policy: Any) -> dict[str, Any]:
    """Validate and normalize the HTTP method and redirect policy."""
    if not isinstance(policy, dict):
        raise ScopeConfigurationError("http_policy must be a mapping")
    methods = policy.get("allowed_methods")
    if not isinstance(methods, list) or not methods or any(not isinstance(method, str) for method in methods):
        raise ScopeConfigurationError("http_policy.allowed_methods must be a non-empty list")
    normalized_methods = [method.upper() for method in methods]
    if len(set(normalized_methods)) != len(normalized_methods) or not set(normalized_methods).issubset(HTTP_METHODS):
        raise ScopeConfigurationError("http_policy.allowed_methods contains duplicates or unsupported methods")
    follow = policy.get("follow_redirects")
    redirects = policy.get("max_redirects")
    if not isinstance(follow, bool):
        raise ScopeConfigurationError("http_policy.follow_redirects must be a boolean")
    if not isinstance(redirects, int) or isinstance(redirects, bool) or not 0 <= redirects <= 10:
        raise ScopeConfigurationError("http_policy.max_redirects must be an integer from 0 to 10")
    return {"allowed_methods": normalized_methods, "follow_redirects": follow,
            "max_redirects": redirects}


def scope_constraints_snapshot(scope: dict[str, Any]) -> dict[str, Any]:
    """Return only the scope rules required by tools running in the sandbox."""
    return {"http_policy": validate_http_policy(scope.get("http_policy")),
            "targets": {"allowed": deepcopy(scope["targets"]["allowed"]),
                        "denied": deepcopy(scope["targets"]["denied"])},
            "sandbox_network": validate_sandbox_network_policy(
                scope.get("sandbox_network"), scope.get("targets"))}


def validate_sandbox_network_policy(policy: Any, targets: Any = None) -> dict[str, Any]:
    """Validate no-network, internal-lab, and fail-closed scoped-egress profiles.

    Scoped egress accepts only domain/host targets and rejects literal private,
    loopback, link-local, reserved, and metadata addresses. The sandbox manager
    still requires a separately verified proxy/firewall runtime before launch.
    """
    if not isinstance(policy, dict):
        raise ScopeConfigurationError("sandbox_network must be a mapping")
    mode = policy.get("mode", "none")
    allowlist = policy.get("egress_allowlist", [])
    if mode not in {"none", "internal_lab", "scoped_egress"}:
        raise ScopeConfigurationError("sandbox_network.mode must be none, internal_lab, or scoped_egress")
    if policy.get("deny_host_network") is not True:
        raise ScopeConfigurationError("sandbox_network.deny_host_network must be true")
    if not isinstance(allowlist, list) or any(not isinstance(item, str) or not item for item in allowlist):
        raise ScopeConfigurationError("sandbox_network.egress_allowlist must be a list of non-empty strings")
    network_name = policy.get("lab_network_name")
    target_services = policy.get("lab_target_services", [])
    if mode == "internal_lab":
        if not isinstance(network_name, str) or not network_name.strip():
            raise ScopeConfigurationError("internal_lab requires sandbox_network.lab_network_name")
        if (not isinstance(target_services, list) or not target_services
                or any(not isinstance(item, str) or not item.strip() for item in target_services)):
            raise ScopeConfigurationError("internal_lab requires explicit lab_target_services")
    elif network_name is not None and (not isinstance(network_name, str) or not network_name.strip()):
        raise ScopeConfigurationError("lab_network_name must be a non-empty string when provided")
    if mode == "scoped_egress":
        allowed_targets = targets.get("allowed") if isinstance(targets, dict) else None
        if not isinstance(allowed_targets, list) or not allowed_targets:
            raise ScopeConfigurationError("scoped_egress requires non-empty targets.allowed")
        if not all(_is_safe_public_domain_target(item) for item in allowed_targets):
            raise ScopeConfigurationError(
                "scoped_egress targets.allowed must contain only public domain/host rules; private IPs and networks are forbidden")
        if allowlist:
            expected = {item["value"].lower().rstrip(".") for item in allowed_targets}
            configured = {item.lower().rstrip(".") for item in allowlist}
            if configured != expected:
                raise ScopeConfigurationError(
                    "scoped_egress egress_allowlist must exactly match targets.allowed domain rules")
    return {"mode": mode, "deny_host_network": True,
            "egress_allowlist": list(allowlist),
            "lab_network_name": network_name,
            "lab_target_services": list(target_services) if isinstance(target_services, list) else []}


def _is_safe_public_domain_target(rule: Any) -> bool:
    """Reject non-domain rules and literals that could address local services."""
    if not isinstance(rule, dict) or rule.get("type") != "domain":
        return False
    value = rule.get("value")
    if not isinstance(value, str) or not value.strip():
        return False
    host = value.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or "*" in host or "/" in host or ":" in host:
        return False
    if host in {"localhost", "metadata", "metadata.google.internal"}:
        return False
    if host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example")):
        return False
    labels = host.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or any(not (char.isascii() and (char.isalnum() or char == "-")) for char in label)
        for label in labels
    ):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


@dataclass(frozen=True)
class DockerNetworkState:
    """Observed Docker network controls for the sandbox to be launched."""

    network_mode: str
    deny_host_network: bool
    egress_allowlist: tuple[str, ...] = ()
    policy_enforced: bool = False
    internal: bool = False
    network_name: str | None = None
    connected_services: tuple[str, ...] = ()
    lab_subnets: tuple[str, ...] = ()
    lab_service_ips: tuple[tuple[str, str], ...] = ()
    connected_container_details: tuple[str, ...] = ()
    proxy_url: str | None = None

    @classmethod
    def from_mapping(cls, config: dict[str, Any]) -> "DockerNetworkState":
        """Build a runtime network snapshot from an integration-provided mapping."""
        allowlist = config.get("egress_allowlist", ())
        valid_allowlist = isinstance(allowlist, (list, tuple)) and all(isinstance(item, str) for item in allowlist)
        service_ips = config.get("lab_service_ips") or ()
        proxy_url = config.get("proxy_url")
        return cls(network_mode=str(config.get("network_mode", "")),
                   deny_host_network=config.get("deny_host_network") is True,
                   egress_allowlist=tuple(allowlist) if valid_allowlist else ("<invalid>",),
                   policy_enforced=config.get("policy_enforced") is True and valid_allowlist,
                   internal=config.get("internal") is True,
                   network_name=config.get("network_name"),
                   connected_services=tuple(config.get("connected_services", ())),
                   lab_subnets=tuple(config.get("lab_subnets", ())),
                   lab_service_ips=tuple(tuple(item) for item in service_ips
                                         if isinstance(item, (list, tuple)) and len(item) == 2),
                   connected_container_details=tuple(config.get("connected_container_details", ())),
                   proxy_url=proxy_url if isinstance(proxy_url, str) and proxy_url else None)


@dataclass(frozen=True)
class GuardrailDecision:
    """Decision returned by guardrails without executing an action."""

    allowed: bool
    step: int
    reason: str
    action_status: ActionStatus | None = None


def load_scope(path: str | Path, today: date | None = None) -> dict[str, Any]:
    """Load and validate scope structure and engagement startup requirements."""
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ScopeConfigurationError(f"Scope file not found: {scope_path}")
    try:
        scope = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError) as exc:
        raise ScopeConfigurationError(f"Unable to read scope: {exc}") from exc
    _validate_scope_shape(scope)
    authorization_ref = Path(scope["engagement"]["authorization_ref"])
    if not authorization_ref.is_absolute():
        authorization_ref = scope_path.parent.parent / authorization_ref
    if not authorization_ref.is_file():
        raise ScopeConfigurationError("authorization_ref must point to an existing file")
    if not scope["targets"]["allowed"]:
        raise ScopeConfigurationError("targets.allowed must not be empty")
    if scope["sandbox_network"]["deny_host_network"] is not True:
        raise ScopeConfigurationError("sandbox_network.deny_host_network must be true")
    current = today or date.today()
    start = date.fromisoformat(scope["engagement"]["start_date"])
    end = date.fromisoformat(scope["engagement"]["end_date"])
    if start > end:
        raise ScopeConfigurationError("engagement.start_date must not be after end_date")
    if current < start or current > end:
        raise ScopeConfigurationError("Current date is outside the authorized engagement period")
    return scope


def _validate_scope_shape(scope: Any) -> None:
    """Reject missing, mistyped or malformed required scope fields."""
    if not isinstance(scope, dict) or scope.get("version") != 1:
        raise ScopeConfigurationError("scope must be a mapping with version: 1")
    required = {"engagement", "targets", "actions", "rate_limits", "sandbox_network", "escalation", "http_policy"}
    if not required.issubset(scope):
        raise ScopeConfigurationError(f"Missing scope sections: {sorted(required - set(scope))}")
    engagement = scope["engagement"]
    if not isinstance(engagement, dict) or not all(
        isinstance(engagement.get(key), str) and engagement[key]
        for key in ("name", "authorized_by", "authorization_ref", "start_date", "end_date")
    ):
        raise ScopeConfigurationError("engagement metadata is incomplete")
    for key in ("start_date", "end_date"):
        try:
            date.fromisoformat(engagement[key])
        except ValueError as exc:
            raise ScopeConfigurationError(f"Invalid engagement.{key}") from exc
    targets = scope["targets"]
    if not isinstance(targets, dict) or not isinstance(targets.get("allowed"), list) or not isinstance(targets.get("denied"), list):
        raise ScopeConfigurationError("targets.allowed and targets.denied must be lists")
    for item in targets["allowed"] + targets["denied"]:
        if not isinstance(item, dict) or item.get("type") not in {"domain", "cidr", "ip"} or not isinstance(item.get("value"), str):
            raise ScopeConfigurationError("Each target requires type domain/cidr/ip and a string value")
    actions = scope["actions"]
    if not isinstance(actions, dict) or not isinstance(actions.get("allowed"), list) or not isinstance(actions.get("denied"), list):
        raise ScopeConfigurationError("actions.allowed and actions.denied must be lists")
    limits = scope["rate_limits"]
    if not isinstance(limits, dict) or not isinstance(limits.get("requests_per_second"), (int, float)) or limits["requests_per_second"] <= 0 or not isinstance(limits.get("max_concurrent_connections"), int) or limits["max_concurrent_connections"] <= 0:
        raise ScopeConfigurationError("rate_limits must contain positive request and connection limits")
    network = scope["sandbox_network"]
    if not isinstance(network, dict) or not isinstance(network.get("egress_allowlist"), list):
        raise ScopeConfigurationError("sandbox_network.egress_allowlist must be a list")
    validate_sandbox_network_policy(network, targets)
    if not isinstance(scope["escalation"], dict):
        raise ScopeConfigurationError("escalation must be a mapping")
    validate_http_policy(scope["http_policy"])


def _target_matches(target: str, rule: dict[str, str]) -> bool:
    """Match a host or IP against a domain glob, IP or CIDR rule."""
    if not isinstance(rule, dict) or rule.get("type") not in {"domain", "cidr", "ip"} or not isinstance(rule.get("value"), str):
        return False
    value, kind = rule["value"].lower().rstrip("."), rule["type"]
    candidate = target.lower().rstrip(".")
    if kind == "domain":
        return fnmatch.fnmatchcase(candidate, value)
    try:
        address = ipaddress.ip_address(candidate)
        if kind == "ip":
            return address == ipaddress.ip_address(value)
        return address in ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False


def runtime_lab_alias_matches(target: str, targets: dict[str, Any], sandbox_network: dict[str, Any],
                              aliases: Any, lab_subnets: Any, lab_service_ips: Any) -> bool:
    """Accept only an IP alias bound to an allowed hostname in the internal lab."""
    if (sandbox_network.get("mode") != "internal_lab"
            or sandbox_network.get("deny_host_network") is not True
            or not isinstance(aliases, list) or not isinstance(lab_subnets, list)
            or not isinstance(lab_service_ips, list)):
        return False
    denied = targets.get("denied", [])
    allowed = targets.get("allowed", [])
    if any(_target_matches(target, rule) for rule in denied):
        return False
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return False
    networks = []
    for subnet in lab_subnets:
        try:
            networks.append(ipaddress.ip_network(subnet, strict=False))
        except (TypeError, ValueError):
            continue
    if not any(address in network for network in networks):
        return False
    for alias in aliases:
        if not isinstance(alias, dict):
            continue
        if alias.get("network_name") != sandbox_network.get("lab_network_name"):
            continue
        if str(alias.get("address", "")) != str(address) or not alias.get("source_action_log_id"):
            continue
        hostname = alias.get("hostname")
        service = alias.get("lab_service")
        if (not isinstance(hostname, str) or not hostname or not isinstance(service, str)
                or hostname.casefold() != service.casefold()
                or service not in sandbox_network.get("lab_target_services", [])):
            continue
        if not any(isinstance(item, (list, tuple)) and len(item) == 2
                   and item[0] == service and str(item[1]) == str(address)
                   for item in lab_service_ips):
            continue
        if any(_target_matches(hostname, rule) for rule in denied):
            continue
        if any(_target_matches(hostname, rule) for rule in allowed):
            return True
    return False


def validate_network(scope: dict[str, Any], actual: DockerNetworkState | dict[str, Any] | None) -> tuple[bool, str]:
    """Verify observed Docker networking enforces host denial and no excess egress."""
    if actual is None:
        return False, "Runtime Docker network configuration was not supplied"
    if isinstance(actual, dict):
        state = DockerNetworkState.from_mapping(actual)
    elif isinstance(actual, DockerNetworkState):
        state = actual
    else:
        return False, "Runtime Docker network configuration has an invalid type"
    if not state.deny_host_network or state.network_mode.lower() == "host":
        return False, "Docker host networking is not denied"
    policy = validate_sandbox_network_policy(scope["sandbox_network"], scope.get("targets"))
    if policy["mode"] == "none":
        if state.network_mode.lower() != "none":
            return False, "Sandbox must use Docker network_mode=none"
        if state.egress_allowlist:
            return False, "network_mode=none cannot provide the declared egress allowlist"
        return True, "Docker network is isolated (no egress)"
    if policy["mode"] == "scoped_egress":
        if state.network_mode != "scoped_egress":
            return False, ("Sandbox is not attached to the validated internal egress "
                           "proxy/firewall network")
        if not state.internal:
            return False, ("Docker egress network must be internal so workers cannot bypass "
                           "the allowlist-enforcing proxy/firewall")
        if state.network_name != EGRESS_NETWORK_NAME:
            return False, "Docker egress network name does not match scope"
        if not state.policy_enforced:
            return False, "Docker egress proxy enforcement was not validated"
        if state.proxy_url != EGRESS_PROXY_URL:
            return False, "Docker egress proxy endpoint was not verified"
        permitted_services = {EGRESS_PROXY_SERVICE, "artex-sandbox"}
        connected_services = set(state.connected_services)
        if EGRESS_PROXY_SERVICE not in connected_services:
            return False, "The allowlist-enforcing egress proxy is not attached to the egress network"
        if not connected_services.issubset(permitted_services):
            out_of_scope = sorted(connected_services - permitted_services)
            details = [detail for detail in state.connected_container_details
                       if any(f"service={service}" in detail for service in out_of_scope)]
            detail_text = "; ".join(details) if details else ", ".join(out_of_scope)
            return False, ("An out-of-scope service is attached to the egress network: "
                           f"{detail_text}")
        allowed_domains = {
            str(rule["value"]).strip().lower().rstrip(".")
            for rule in scope.get("targets", {}).get("allowed", [])
            if isinstance(rule, dict) and rule.get("type") == "domain"
            and isinstance(rule.get("value"), str)
        }
        expected = ({item.strip().lower().rstrip(".") for item in policy["egress_allowlist"]}
                    if policy["egress_allowlist"] else allowed_domains)
        observed = {item.strip().lower().rstrip(".") for item in state.egress_allowlist}
        if not expected:
            return False, "Docker egress allowlist has no scope-allowed domains"
        if observed != expected:
            return False, "Docker egress allowlist does not match the scope allowlist"
        return True, "Docker egress is enforced by the verified allowlist proxy"
    if state.network_mode != "internal_lab":
        return False, "Sandbox is not attached to the validated internal lab network"
    if not state.internal:
        return False, "Docker lab network is not marked internal"
    if state.network_name != policy["lab_network_name"]:
        return False, "Docker lab network name does not match scope"
    if not state.lab_subnets:
        return False, "Docker internal lab network has no validated IPAM subnet"
    try:
        for subnet in state.lab_subnets:
            ipaddress.ip_network(subnet, strict=False)
    except (TypeError, ValueError):
        return False, "Docker internal lab network has an invalid IPAM subnet"
    if not state.policy_enforced:
        return False, "Docker internal lab network was not validated"
    permitted_services = set(policy["lab_target_services"]) | {"artex-sandbox", "artex-orchestrator"}
    connected_services = set(state.connected_services)
    if not set(policy["lab_target_services"]).issubset(connected_services):
        return False, "A configured lab target service is not attached to the internal network"
    if not connected_services.issubset(permitted_services):
        out_of_scope = sorted(connected_services - permitted_services)
        details = [detail for detail in state.connected_container_details
                   if any(f"service={service}" in detail for service in out_of_scope)]
        detail_text = "; ".join(details) if details else ", ".join(out_of_scope)
        return False, ("An out-of-scope service is attached to the internal lab network: "
                       f"{detail_text}")
    expected = set(scope["sandbox_network"]["egress_allowlist"])
    observed = set(state.egress_allowlist)
    if not state.policy_enforced:
        return False, "Docker egress allowlist has no verified enforcement policy"
    if not observed.issubset(expected):
        return False, "Docker egress exceeds scope allowlist"
    return True, "Docker network policy is within scope"


def evaluate_intent(
    intent: Intent,
    target: str,
    scope: dict[str, Any],
    actual_network: DockerNetworkState | dict[str, Any] | None,
    rate_limiter: Callable[[dict[str, Any]], None] | None = None,
    today: date | None = None,
) -> GuardrailDecision:
    """Apply the mandated eight-step validation sequence before execution."""
    current = today or date.today()
    start = date.fromisoformat(scope["engagement"]["start_date"])
    end = date.fromisoformat(scope["engagement"]["end_date"])
    if not start <= current <= end:
        return GuardrailDecision(False, 1, "Engagement is outside its authorized date range", ActionStatus.SCOPE_REJECTED)
    snapshot_targets = intent.constraints.get("targets")
    snapshot_denied = (snapshot_targets.get("denied", [])
                       if isinstance(snapshot_targets, dict)
                       and isinstance(snapshot_targets.get("denied", []), list) else [])
    denied_rules = [*scope["targets"]["denied"], *snapshot_denied]
    if any(_target_matches(target, rule) for rule in denied_rules):
        return GuardrailDecision(False, 2, "Target matches targets.denied", ActionStatus.SCOPE_REJECTED)
    if not any(_target_matches(target, rule) for rule in scope["targets"]["allowed"]):
        allowed_text = ", ".join(
            f"{rule.get('type')}:{rule.get('value')}" for rule in scope["targets"]["allowed"]
            if isinstance(rule, dict)
        ) or "(none)"
        return GuardrailDecision(
            False, 3,
            f"Target {target!r} does not match targets.allowed ({allowed_text}); "
            "use the original in-scope hostname when a resolved IP is not explicitly allowed",
            ActionStatus.SCOPE_REJECTED,
        )
    action = intent.type.value
    allowed_actions = scope["actions"]["allowed"]
    allowed_text = ", ".join(str(value) for value in allowed_actions) or "(none)"
    if action in scope["actions"]["denied"]:
        return GuardrailDecision(False, 4,
                                 f"Action {action} matches actions.denied; denied actions always win. "
                                 f"actions.allowed: {allowed_text}", ActionStatus.SCOPE_REJECTED)
    if action not in allowed_actions:
        return GuardrailDecision(False, 5,
                                 f"Action {action} is not listed in actions.allowed; "
                                 f"allowed actions: {allowed_text}", ActionStatus.SCOPE_REJECTED)
    try:
        validate_http_policy(scope["http_policy"])
        if "http_policy" in intent.constraints:
            snapshot_policy = validate_http_policy(intent.constraints["http_policy"])
            live_policy = validate_http_policy(scope["http_policy"])
            if not set(snapshot_policy["allowed_methods"]).issubset(live_policy["allowed_methods"]):
                raise ScopeConfigurationError("Intent snapshot enables HTTP methods outside current policy")
            if snapshot_policy["follow_redirects"] and not live_policy["follow_redirects"]:
                raise ScopeConfigurationError("Intent snapshot enables redirects outside current policy")
            if snapshot_policy["max_redirects"] > live_policy["max_redirects"]:
                raise ScopeConfigurationError("Intent snapshot exceeds current max_redirects")
        if "sandbox_network" in intent.constraints:
            snapshot_network = validate_sandbox_network_policy(
                intent.constraints["sandbox_network"], intent.constraints.get("targets"))
            live_network = validate_sandbox_network_policy(
                scope["sandbox_network"], scope.get("targets"))
            if snapshot_network["mode"] != live_network["mode"]:
                raise ScopeConfigurationError("Intent snapshot network mode differs from current scope")
            if snapshot_network["lab_network_name"] != live_network["lab_network_name"]:
                raise ScopeConfigurationError("Intent snapshot lab network differs from current scope")
            if snapshot_network["lab_target_services"] != live_network["lab_target_services"]:
                raise ScopeConfigurationError("Intent snapshot lab services differ from current scope")
            if not set(snapshot_network["egress_allowlist"]).issubset(live_network["egress_allowlist"]):
                raise ScopeConfigurationError("Intent snapshot broadens the sandbox egress allowlist")
        if "targets" in intent.constraints:
            snapshot_targets = intent.constraints["targets"]
            if (not isinstance(snapshot_targets, dict)
                    or not isinstance(snapshot_targets.get("allowed"), list)
                    or not isinstance(snapshot_targets.get("denied"), list)):
                raise ScopeConfigurationError("Intent target scope snapshot is malformed")
            if any(not isinstance(rule, dict) or rule.get("type") not in {"domain", "cidr", "ip"}
                   or not isinstance(rule.get("value"), str)
                   for rule in snapshot_targets["allowed"] + snapshot_targets["denied"]):
                raise ScopeConfigurationError("Intent target scope snapshot contains an invalid rule")
            live_targets = scope["targets"]
            if snapshot_targets["allowed"] != live_targets["allowed"]:
                raise ScopeConfigurationError("Intent target snapshot may not broaden or replace targets.allowed")
            if not set(map(repr, live_targets["denied"])).issubset(set(map(repr, snapshot_targets["denied"]))):
                raise ScopeConfigurationError("Intent target snapshot may not remove targets.denied rules")
    except ScopeConfigurationError as exc:
        return GuardrailDecision(False, 5, f"Invalid HTTP/scope constraints: {exc}", ActionStatus.SCOPE_REJECTED)
    if rate_limiter is not None:
        rate_limiter(scope["rate_limits"])
    valid, reason = validate_network(scope, actual_network)
    if not valid:
        return GuardrailDecision(False, 7, reason, ActionStatus.SCOPE_REJECTED)
    return GuardrailDecision(True, 8, "All scope and runtime checks passed")
