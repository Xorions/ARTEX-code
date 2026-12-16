"""Strict scope validation before any sandbox action is executed."""

import fnmatch
import ipaddress
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Callable

import yaml

from src.agents.state import ActionStatus, Intent


class ScopeConfigurationError(ValueError):
    """Raised when scope configuration is missing, malformed or unauthorized."""


@dataclass(frozen=True)
class DockerNetworkState:
    """Observed Docker network controls for the sandbox to be launched."""

    network_mode: str
    deny_host_network: bool
    egress_allowlist: tuple[str, ...] = ()
    policy_enforced: bool = False

    @classmethod
    def from_mapping(cls, config: dict[str, Any]) -> "DockerNetworkState":
        """Build a runtime network snapshot from an integration-provided mapping."""
        allowlist = config.get("egress_allowlist", ())
        valid_allowlist = isinstance(allowlist, (list, tuple)) and all(isinstance(item, str) for item in allowlist)
        return cls(network_mode=str(config.get("network_mode", "")),
                   deny_host_network=config.get("deny_host_network") is True,
                   egress_allowlist=tuple(allowlist) if valid_allowlist else ("<invalid>",),
                   policy_enforced=config.get("policy_enforced") is True and valid_allowlist)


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
    required = {"engagement", "targets", "actions", "rate_limits", "sandbox_network", "escalation"}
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
    if not isinstance(scope["escalation"], dict):
        raise ScopeConfigurationError("escalation must be a mapping")


def _target_matches(target: str, rule: dict[str, str]) -> bool:
    """Match a host or IP against a domain glob, IP or CIDR rule."""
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
    if state.network_mode.lower() == "none":
        if state.egress_allowlist:
            return False, "network_mode=none cannot provide the declared egress allowlist"
        return True, "Docker network is isolated (no egress)"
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
    if any(_target_matches(target, rule) for rule in scope["targets"]["denied"]):
        return GuardrailDecision(False, 2, "Target matches targets.denied", ActionStatus.SCOPE_REJECTED)
    if not any(_target_matches(target, rule) for rule in scope["targets"]["allowed"]):
        return GuardrailDecision(False, 3, "Target does not match targets.allowed", ActionStatus.SCOPE_REJECTED)
    action = intent.type.value
    if action in scope["actions"]["denied"]:
        return GuardrailDecision(False, 4, "Action matches actions.denied", ActionStatus.SCOPE_REJECTED)
    if action not in scope["actions"]["allowed"]:
        return GuardrailDecision(False, 5, "Action is not listed in actions.allowed", ActionStatus.SCOPE_REJECTED)
    if rate_limiter is not None:
        rate_limiter(scope["rate_limits"])
    valid, reason = validate_network(scope, actual_network)
    if not valid:
        return GuardrailDecision(False, 7, reason, ActionStatus.SCOPE_REJECTED)
    return GuardrailDecision(True, 8, "All scope and runtime checks passed")
