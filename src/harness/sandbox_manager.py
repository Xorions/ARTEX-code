"""Run worker scripts in isolated, resource-limited Docker containers."""

import json
import ipaddress
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from src.harness.egress_proxy import render_squid_config
from src.harness.guardrails import (
    DockerNetworkState,
    EGRESS_NETWORK_NAME,
    EGRESS_PROXY_CONFIG_PATH,
    EGRESS_PROXY_SERVICE,
    EGRESS_PROXY_URL,
    validate_http_policy,
    validate_sandbox_network_policy,
    validate_network,
)
from src.harness.output_parser import parse_outputs


DOCKER_VERIFY_TIMEOUT_SECONDS = 30
# Docker Desktop on Windows can stall when several parallel workers invoke
# `docker inspect` at once, so network/proxy verification runs one at a time.
_DOCKER_VERIFY_LOCK = threading.Lock()


class SandboxNetworkStateError(RuntimeError):
    """The sandbox network could not be verified before execution."""


def resolve_tools_sdk_host_path(path_override: str | Path | None = None) -> Path:
    """Resolve the host-visible SDK directory for Docker's read-only bind mount.

    Args:
        path_override: Optional path supplied by ``HOST_TOOLS_SDK_PATH``. This
            is useful when the orchestrator runs in Docker-in-Docker and the
            Docker daemon sees the SDK at a different host path.

    Returns:
        An absolute existing directory containing the Tools SDK.

    Raises:
        FileNotFoundError: If the selected path does not exist or is not a directory.
    """
    selected = path_override if path_override is not None else os.environ.get("HOST_TOOLS_SDK_PATH")
    if (not selected and os.environ.get("ARTEX_DOCKER_IN_DOCKER") == "1"
            and Path("/.dockerenv").exists()):
        raise FileNotFoundError(
            "HOST_TOOLS_SDK_PATH is required when the orchestrator runs in Docker/Docker-in-Docker; "
            "set it to the SDK path visible to the Docker daemon")
    path = (Path(selected).expanduser().resolve() if selected else
            (Path(__file__).resolve().parents[2] / "sandbox_env" / "tools_sdk").resolve())
    if not path.is_dir():
        source = "HOST_TOOLS_SDK_PATH" if selected else "repository sandbox_env/tools_sdk"
        raise FileNotFoundError(f"Tools SDK bind-mount source from {source} is not a directory: {path}")
    return path


@dataclass(frozen=True)
class SandboxResult:
    """Captured process result from one disposable sandbox container."""

    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


class SandboxManager:
    """Create and remove Docker containers with a default-deny network."""

    def __init__(self, image: str = "artex-lite-sandbox:latest", docker_binary: str = "docker",
                 memory_limit: str = "512m", cpu_limit: str = "1.0",
                 max_output_chars: int = 2_000,
                 host_tools_sdk_path: str | Path | None = None) -> None:
        """Configure Docker CLI and conservative container resource limits."""
        if not image or not memory_limit or not cpu_limit:
            raise ValueError("image and resource limits must be non-empty")
        if not 1 <= max_output_chars <= 2_000:
            raise ValueError("max_output_chars must be between 1 and 2000")
        self.image = image
        self.docker_binary = docker_binary
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.max_output_chars = max_output_chars
        self.tools_sdk_host_path = resolve_tools_sdk_host_path(host_tools_sdk_path)

    @staticmethod
    def _run_docker_verify(command: list[str]) -> subprocess.CompletedProcess[str]:
        """Run a read-only Docker verification command, retrying one timeout.

        Parallel workers share one lock around verification, but Docker Desktop
        can still transiently stall a single CLI call. Each attempt waits
        ``DOCKER_VERIFY_TIMEOUT_SECONDS``; a timeout is retried once and then
        fails closed with a descriptive error.
        """
        for attempt in range(2):
            try:
                return subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=DOCKER_VERIFY_TIMEOUT_SECONDS, check=False)
            except subprocess.TimeoutExpired as exc:
                if attempt == 0:
                    continue
                raise RuntimeError(
                    "Docker network verification command timed out after "
                    f"{DOCKER_VERIFY_TIMEOUT_SECONDS} seconds (retried once): "
                    + " ".join(command)) from exc
        raise AssertionError("unreachable")

    def network_state(self, network_policy: dict[str, Any] | None = None,
                      targets: dict[str, Any] | None = None) -> DockerNetworkState:
        """Inspect and validate none, internal-lab, and scoped-egress modes.

        Lab networks must use Docker's internal bridge mode and may contain only
        the explicitly named Compose target services plus ARTEX sandbox workers.
        Scoped egress requires the dedicated internal ``artex-egress`` bridge,
        a running allowlist-enforcing proxy attached to it, and a generated proxy
        config that exactly matches the current scope allowlist. Any failed
        verification fails closed instead of falling back to an open bridge.
        Verification is serialized across worker threads to avoid piling up
        Docker CLI inspections on Docker Desktop.
        """
        with _DOCKER_VERIFY_LOCK:
            return self._verify_network_state(network_policy, targets)

    def _verify_network_state(self, network_policy: dict[str, Any] | None,
                              targets: dict[str, Any] | None) -> DockerNetworkState:
        policy = validate_sandbox_network_policy(network_policy or {
            "mode": "none", "deny_host_network": True, "egress_allowlist": []}, targets)
        if policy["mode"] == "scoped_egress":
            return self._scoped_egress_network_state(policy, targets)
        if policy["mode"] == "none":
            completed = self._run_docker_verify([self.docker_binary, "network", "inspect", "none"])
            if completed.returncode != 0:
                detail = (completed.stderr or "").strip() or (completed.stdout or "").strip()
                raise RuntimeError(f"Unable to inspect Docker's none network: {detail}")
            try:
                networks = json.loads(completed.stdout)
                if not isinstance(networks, list) or not networks or not isinstance(networks[0], dict):
                    raise ValueError("expected a non-empty Docker network object list")
                network = networks[0]
            except (json.JSONDecodeError, IndexError, TypeError, ValueError) as exc:
                raise RuntimeError(f"Docker returned an invalid none-network inspection: {exc}") from exc
            if network.get("Name") != "none" or network.get("Driver") != "null":
                raise RuntimeError("Docker none network is not the isolated null network")
            return DockerNetworkState(network_mode="none", deny_host_network=True,
                                      egress_allowlist=(), policy_enforced=True)

        network_name = policy["lab_network_name"]
        completed = self._run_docker_verify([self.docker_binary, "network", "inspect", network_name])
        if completed.returncode != 0:
            detail = (completed.stderr or "").strip() or (completed.stdout or "").strip()
            raise RuntimeError(f"Unable to inspect configured Docker lab network: {detail}")
        try:
            networks = json.loads(completed.stdout)
            if not isinstance(networks, list) or not networks or not isinstance(networks[0], dict):
                raise ValueError("expected a non-empty Docker network object list")
            network = networks[0]
        except (json.JSONDecodeError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError(f"Docker returned an invalid lab-network inspection: {exc}") from exc
        if network.get("Name") != network_name or network.get("Driver") != "bridge" or network.get("Internal") is not True:
            raise RuntimeError("Lab network must be the configured internal Docker bridge")
        ipam = network.get("IPAM")
        configs = ipam.get("Config", []) if isinstance(ipam, dict) else []
        lab_subnets: list[str] = []
        if isinstance(configs, list):
            for item in configs:
                if not isinstance(item, dict) or not isinstance(item.get("Subnet"), str):
                    continue
                try:
                    normalized_subnet = str(ipaddress.ip_network(item["Subnet"], strict=False))
                except ValueError:
                    continue
                if normalized_subnet not in lab_subnets:
                    lab_subnets.append(normalized_subnet)
        if not lab_subnets:
            raise RuntimeError("Docker internal lab network has no valid IPAM subnet")
        connected_services: list[str] = []
        connected_container_details: list[str] = []
        lab_service_ips: list[tuple[str, str]] = []
        container_entries = network.get("Containers") or {}
        if not isinstance(container_entries, dict):
            raise RuntimeError("Docker lab network returned an invalid Containers mapping")
        for container_id, network_endpoint in container_entries.items():
            inspect = self._run_docker_verify([self.docker_binary, "inspect", container_id])
            if inspect.returncode != 0:
                detail = (inspect.stderr or "").strip() or (inspect.stdout or "").strip()
                # Docker Desktop can remove a one-shot container after the
                # first network snapshot and before this inspect call.
                # Ignore only a disappeared old entry after confirming no new
                # attachment or network change appeared in a fresh snapshot.
                refreshed = self._run_docker_verify(
                    [self.docker_binary, "network", "inspect", network_name])
                refresh_detail = (refreshed.stderr or "").strip() or (refreshed.stdout or "").strip()
                disappeared = False
                if refreshed.returncode == 0:
                    try:
                        refreshed_networks = json.loads(refreshed.stdout)
                        current = refreshed_networks[0]
                        current_entries = current.get("Containers") or {}
                        ipam_data = current.get("IPAM")
                        current_configs = ipam_data.get("Config", []) if isinstance(ipam_data, dict) else []
                        current_subnets: list[str] = []
                        valid_ipam = isinstance(current_configs, list) and bool(current_configs)
                        if valid_ipam:
                            for item in current_configs:
                                if not isinstance(item, dict) or not isinstance(item.get("Subnet"), str):
                                    valid_ipam = False
                                    break
                                current_subnets.append(str(ipaddress.ip_network(item["Subnet"], strict=False)))
                        disappeared = (
                            isinstance(current, dict)
                            and current.get("Name") == network_name
                            and current.get("Driver") == "bridge"
                            and current.get("Internal") is True
                            and valid_ipam
                            and current_subnets == sorted(lab_subnets)
                            and isinstance(current_entries, dict)
                            and container_id not in current_entries
                            and set(current_entries).issubset(container_entries)
                        )
                    except (json.JSONDecodeError, IndexError, TypeError, ValueError, AttributeError):
                        disappeared = False
                if disappeared:
                    continue
                raise RuntimeError(
                    "Unable to verify a service attached to the lab network "
                    f"(container_id={container_id}): {detail or refresh_detail or 'Docker inspect failed'}"
                )
            try:
                details = json.loads(inspect.stdout)
                if not isinstance(details, list) or not details or not isinstance(details[0], dict):
                    raise ValueError("expected a non-empty Docker inspect object list")
                container = details[0]
                config = container.get("Config")
                labels = config.get("Labels") if isinstance(config, dict) else None
                if labels is None:
                    labels = {}
                if not isinstance(labels, dict) or any(not isinstance(key, str) for key in labels):
                    raise ValueError("Config.Labels must be a mapping with string keys")
                for trusted_key in ("com.docker.compose.service", "artex.role"):
                    if trusted_key in labels and not isinstance(labels[trusted_key], str):
                        raise ValueError(f"Config.Labels[{trusted_key!r}] must be a string")
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                raise RuntimeError(f"Docker returned invalid labels for a lab-network container: {exc}") from exc
            service = labels.get("com.docker.compose.service")
            role = labels.get("artex.role")
            container_name = str(container.get("Name", ""))
            if role in {"sandbox", "orchestrator"}:
                service = f"artex-{role}"
            elif not service:
                service = self._compose_service_from_container_name(
                    container_name, policy["lab_target_services"])
            label_text = json.dumps(labels, ensure_ascii=True, sort_keys=True)
            if service:
                connected_services.append(service)
                connected_container_details.append(
                    f"container={container_name or container_id}, service={service}, labels={label_text}")
                if service in policy["lab_target_services"] and isinstance(network_endpoint, dict):
                    for address_key in ("IPv4Address", "IPv6Address"):
                        raw_address = network_endpoint.get(address_key)
                        if not isinstance(raw_address, str) or not raw_address:
                            continue
                        try:
                            address = str(ipaddress.ip_interface(raw_address).ip)
                        except ValueError:
                            continue
                        if (service, address) not in lab_service_ips:
                            lab_service_ips.append((service, address))
            else:
                raise RuntimeError(
                    "Unrecognized container attached to the internal lab network: "
                    f"container={container_name or container_id}, labels={label_text}")
        state = DockerNetworkState(
            network_mode="internal_lab", deny_host_network=True,
            egress_allowlist=tuple(policy["egress_allowlist"]), policy_enforced=True,
            internal=True, network_name=network_name,
            connected_services=tuple(connected_services),
            lab_subnets=tuple(lab_subnets),
            lab_service_ips=tuple(lab_service_ips),
            connected_container_details=tuple(connected_container_details),
        )
        allowed_actual, reason = validate_network({"sandbox_network": policy}, state)
        if not allowed_actual:
            raise RuntimeError(reason)
        return state

    def _scoped_egress_network_state(self, policy: dict[str, Any],
                                     targets: Any) -> DockerNetworkState:
        """Verify the internal egress network, proxy container, and generated allowlist."""
        if not isinstance(targets, dict):
            raise RuntimeError("scoped_egress requires target scope for proxy verification")
        expected_config = render_squid_config({"sandbox_network": policy, "targets": targets})
        completed = self._run_docker_verify(
            [self.docker_binary, "network", "inspect", EGRESS_NETWORK_NAME])
        if completed.returncode != 0:
            detail = (completed.stderr or "").strip() or (completed.stdout or "").strip()
            raise RuntimeError(f"Unable to inspect configured Docker egress network: {detail}")
        try:
            networks = json.loads(completed.stdout)
            if not isinstance(networks, list) or not networks or not isinstance(networks[0], dict):
                raise ValueError("expected a non-empty Docker network object list")
            network = networks[0]
        except (json.JSONDecodeError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError(f"Docker returned an invalid egress-network inspection: {exc}") from exc
        if (network.get("Name") != EGRESS_NETWORK_NAME
                or network.get("Driver") != "bridge"
                or network.get("Internal") is not True):
            raise RuntimeError(
                "Egress network must be the dedicated internal Docker bridge so workers cannot bypass the proxy")
        container_entries = network.get("Containers") or {}
        if not isinstance(container_entries, dict):
            raise RuntimeError("Docker egress network returned an invalid Containers mapping")
        connected_services: list[str] = []
        connected_container_details: list[str] = []
        proxy_container_id: str | None = None
        for container_id in container_entries:
            inspect = self._run_docker_verify(
                [self.docker_binary, "inspect", container_id])
            if inspect.returncode != 0:
                detail = (inspect.stderr or "").strip() or (inspect.stdout or "").strip()
                raise RuntimeError(
                    "Unable to verify a container attached to the egress network "
                    f"(container_id={container_id}): {detail or 'Docker inspect failed'}")
            try:
                details = json.loads(inspect.stdout)
                if not isinstance(details, list) or not details or not isinstance(details[0], dict):
                    raise ValueError("expected a non-empty Docker inspect object list")
                container = details[0]
                config = container.get("Config")
                labels = config.get("Labels") if isinstance(config, dict) else None
                if labels is None:
                    labels = {}
                if not isinstance(labels, dict) or any(not isinstance(key, str) for key in labels):
                    raise ValueError("Config.Labels must be a mapping with string keys")
                for trusted_key in ("com.docker.compose.service", "artex.role"):
                    if trusted_key in labels and not isinstance(labels[trusted_key], str):
                        raise ValueError(f"Config.Labels[{trusted_key!r}] must be a string")
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                raise RuntimeError(
                    f"Docker returned invalid labels for an egress-network container: {exc}") from exc
            service = labels.get("com.docker.compose.service")
            role = labels.get("artex.role")
            container_name = str(container.get("Name", ""))
            if role == "egress-proxy" or service == EGRESS_PROXY_SERVICE:
                mapped_service = EGRESS_PROXY_SERVICE
                if proxy_container_id is not None:
                    raise RuntimeError("Multiple egress proxy containers are attached to the egress network")
                proxy_container_id = container_id
                container_state = container.get("State")
                if not isinstance(container_state, dict) or container_state.get("Running") is not True:
                    raise RuntimeError("The egress proxy container is not running")
            elif role == "sandbox":
                mapped_service = "artex-sandbox"
            else:
                label_text = json.dumps(labels, ensure_ascii=True, sort_keys=True)
                raise RuntimeError(
                    "Unrecognized container attached to the egress network: "
                    f"container={container_name or container_id}, labels={label_text}")
            connected_services.append(mapped_service)
            connected_container_details.append(
                f"container={container_name or container_id}, service={mapped_service}, "
                f"labels={json.dumps(labels, ensure_ascii=True, sort_keys=True)}")
        if proxy_container_id is None:
            raise RuntimeError(
                "The allowlist-enforcing egress proxy is not attached to the egress network")
        exec_completed = self._run_docker_verify(
            [self.docker_binary, "exec", proxy_container_id, "cat", EGRESS_PROXY_CONFIG_PATH])
        if exec_completed.returncode != 0:
            detail = (exec_completed.stderr or "").strip() or (exec_completed.stdout or "").strip()
            raise RuntimeError(f"Unable to verify egress proxy allowlist configuration: {detail}")
        actual_config = (exec_completed.stdout or "").replace("\r\n", "\n").strip()
        if actual_config != expected_config.replace("\r\n", "\n").strip():
            raise RuntimeError(
                "Egress proxy allowlist configuration does not match the current scope; "
                "regenerate the egress config and restart the egress profile")
        allowlist = [
            str(rule["value"]).strip().lower().rstrip(".")
            for rule in targets.get("allowed", [])
            if isinstance(rule, dict) and rule.get("type") == "domain" and isinstance(rule.get("value"), str)
        ]
        state = DockerNetworkState(
            network_mode="scoped_egress", deny_host_network=True,
            egress_allowlist=tuple(allowlist), policy_enforced=True,
            internal=True, network_name=EGRESS_NETWORK_NAME,
            connected_services=tuple(connected_services),
            connected_container_details=tuple(connected_container_details),
            proxy_url=EGRESS_PROXY_URL)
        allowed_actual, reason = validate_network({"sandbox_network": policy, "targets": targets}, state)
        if not allowed_actual:
            raise RuntimeError(reason)
        return state

    @staticmethod
    def _compose_service_from_container_name(name: str, allowed_services: list[str]) -> str | None:
        """Recognize an unlabeled Compose target only by its exact service-name pattern."""
        normalized = name.strip().lstrip("/")
        for service in allowed_services:
            escaped = re.escape(service)
            if normalized == service or re.fullmatch(rf".+[-_]{escaped}[-_]\d+", normalized):
                return service
        return None

    def run_script(self, script: str | Path, timeout_seconds: int = 120,
                   extra_args: Sequence[str] = (),
                   constraints: dict[str, Any] | None = None) -> SandboxResult:
        """Execute Python source via stdin in a one-shot isolated container.

        Args:
            script: Python source string or path to a source file.
            timeout_seconds: Maximum container runtime in seconds.
            extra_args: Additional arguments passed after ``python -``.
            constraints: Intent scope snapshot; must contain a valid
                ``http_policy`` and ``targets`` mapping. Compact JSON is passed
                to the container as ``ARTEX_SCOPE_SNAPSHOT``.

        Returns:
            A SandboxResult containing process status, bounded output, duration,
            and timeout state.

        Raises:
            FileNotFoundError: A provided source file does not exist.
            ValueError: Timeout or constraints are invalid.

        Example:
            ``manager.run_script("print('ok')", constraints=intent.constraints)``
        """
        if isinstance(script, Path):
            source_path = script.resolve()
            if not source_path.is_file():
                raise FileNotFoundError(source_path)
            script_source = source_path.read_text(encoding="utf-8")
        elif "\n" not in script and len(script) < 260 and Path(script).is_file():
            script_source = Path(script).read_text(encoding="utf-8")
        else:
            script_source = script
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        actual_network: DockerNetworkState | None = None
        targets: Any = None
        if constraints is not None:
            policy = constraints.get("http_policy")
            targets = constraints.get("targets")
            if not isinstance(policy, dict) or not isinstance(targets, dict):
                raise ValueError("constraints must include http_policy and targets mappings")
            validate_http_policy(policy)
            network_policy = validate_sandbox_network_policy(
                constraints.get("sandbox_network"), targets)
            if (not isinstance(targets.get("allowed"), list) or not targets["allowed"]
                    or not isinstance(targets.get("denied"), list)):
                raise ValueError("constraints.targets must contain allowed and denied lists")
            try:
                actual_network = self.network_state(network_policy, targets)
                permitted, reason = validate_network(
                    {"sandbox_network": network_policy, "targets": targets}, actual_network)
                if not permitted:
                    raise SandboxNetworkStateError(f"Docker network rejected by scope: {reason}")
            except SandboxNetworkStateError:
                raise
            except Exception as exc:
                raise SandboxNetworkStateError(f"Unable to verify Docker network: {exc}") from exc
        else:
            network_policy = {"mode": "none", "deny_host_network": True,
                              "egress_allowlist": [], "lab_network_name": None,
                              "lab_target_services": []}

        if network_policy["mode"] == "none":
            docker_network = "none"
        elif network_policy["mode"] == "scoped_egress":
            docker_network = EGRESS_NETWORK_NAME
        else:
            docker_network = network_policy["lab_network_name"]
        command = [self.docker_binary, "run", "--rm", "-i", "--network", docker_network,
                   "--memory", self.memory_limit, "--cpus", self.cpu_limit,
                   "--pids-limit", "128", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--user", "65534:65534",
                   "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,uid=65534,gid=65534"]
        command.extend(["--mount",
                        f"type=bind,source={self.tools_sdk_host_path},target=/opt/tools_sdk,readonly"])
        if constraints is not None:
            snapshot = json.dumps(constraints, separators=(",", ":"), ensure_ascii=True)
            command.extend(["--env", f"ARTEX_SCOPE_SNAPSHOT={snapshot}"])
        if network_policy["mode"] in {"internal_lab", "scoped_egress"}:
            command.extend(["--label", "artex.role=sandbox"])
        if network_policy["mode"] == "scoped_egress":
            proxy_url = actual_network.proxy_url if actual_network is not None else EGRESS_PROXY_URL
            for key, value in (("HTTP_PROXY", proxy_url), ("HTTPS_PROXY", proxy_url),
                               ("http_proxy", proxy_url), ("https_proxy", proxy_url),
                               ("NO_PROXY", ""), ("no_proxy", "")):
                command.extend(["--env", f"{key}={value}"])
        command.extend([self.image, "python", "-", *extra_args])
        started = time.monotonic()
        try:
            completed = subprocess.run(command, input=script_source, capture_output=True,
                                       text=True, timeout=timeout_seconds, check=False)
            stdout, stderr = parse_outputs(completed.stdout, completed.stderr, self.max_output_chars)
            return SandboxResult(completed.returncode, stdout, stderr,
                                 int((time.monotonic() - started) * 1000))
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = parse_outputs(
                exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout,
                exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr,
                self.max_output_chars)
            return SandboxResult(-1, stdout, stderr, int((time.monotonic() - started) * 1000), True)
