"""Run worker scripts in isolated, resource-limited Docker containers."""

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from src.harness.guardrails import (
    DockerNetworkState,
    validate_http_policy,
    validate_sandbox_network_policy,
    validate_network,
)
from src.harness.output_parser import parse_outputs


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
                 max_output_chars: int = 2_000) -> None:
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

    def network_state(self, network_policy: dict[str, Any] | None = None) -> DockerNetworkState:
        """Inspect and validate either Docker's null network or the internal lab.

        Lab networks must use Docker's internal bridge mode and may contain only
        the explicitly named Compose target services plus ARTEX sandbox workers.
        """
        policy = validate_sandbox_network_policy(network_policy or {
            "mode": "none", "deny_host_network": True, "egress_allowlist": []})
        if policy["mode"] == "none":
            completed = subprocess.run([self.docker_binary, "network", "inspect", "none"],
                                   capture_output=True, text=True, timeout=10, check=False)
            if completed.returncode != 0:
                raise RuntimeError("Unable to inspect Docker's none network")
            try:
                networks = json.loads(completed.stdout)
                network = networks[0]
            except (json.JSONDecodeError, IndexError, TypeError) as exc:
                raise RuntimeError("Docker returned an invalid none-network inspection") from exc
            if network.get("Name") != "none" or network.get("Driver") != "null":
                raise RuntimeError("Docker none network is not the isolated null network")
            return DockerNetworkState(network_mode="none", deny_host_network=True,
                                      egress_allowlist=(), policy_enforced=True)

        network_name = policy["lab_network_name"]
        completed = subprocess.run([self.docker_binary, "network", "inspect", network_name],
                                   capture_output=True, text=True, timeout=10, check=False)
        if completed.returncode != 0:
            raise RuntimeError("Unable to inspect configured Docker lab network")
        try:
            network = json.loads(completed.stdout)[0]
        except (json.JSONDecodeError, IndexError, TypeError) as exc:
            raise RuntimeError("Docker returned an invalid lab-network inspection") from exc
        if network.get("Name") != network_name or network.get("Driver") != "bridge" or network.get("Internal") is not True:
            raise RuntimeError("Lab network must be the configured internal Docker bridge")
        connected_services: list[str] = []
        for container_id in (network.get("Containers") or {}):
            inspect = subprocess.run([self.docker_binary, "inspect", container_id],
                                     capture_output=True, text=True, timeout=10, check=False)
            if inspect.returncode != 0:
                raise RuntimeError("Unable to verify a service attached to the lab network")
            try:
                labels = json.loads(inspect.stdout)[0]["Config"]["Labels"] or {}
            except (json.JSONDecodeError, IndexError, KeyError, TypeError) as exc:
                raise RuntimeError("Docker returned invalid labels for a lab-network container") from exc
            service = labels.get("com.docker.compose.service")
            role = labels.get("artex.role")
            if service:
                connected_services.append(service)
            elif role == "sandbox":
                connected_services.append("artex-sandbox")
            else:
                raise RuntimeError("Unrecognized container attached to the internal lab network")
        state = DockerNetworkState(
            network_mode="internal_lab", deny_host_network=True,
            egress_allowlist=tuple(policy["egress_allowlist"]), policy_enforced=True,
            internal=True, network_name=network_name,
            connected_services=tuple(connected_services),
        )
        allowed_actual, reason = validate_network({"sandbox_network": policy}, state)
        if not allowed_actual:
            raise RuntimeError(reason)
        return state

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
        if constraints is not None:
            policy = constraints.get("http_policy")
            targets = constraints.get("targets")
            if not isinstance(policy, dict) or not isinstance(targets, dict):
                raise ValueError("constraints must include http_policy and targets mappings")
            validate_http_policy(policy)
            network_policy = validate_sandbox_network_policy(constraints.get("sandbox_network"))
            if (not isinstance(targets.get("allowed"), list) or not targets["allowed"]
                    or not isinstance(targets.get("denied"), list)):
                raise ValueError("constraints.targets must contain allowed and denied lists")
            actual_network = self.network_state(network_policy)
            permitted, reason = validate_network({"sandbox_network": network_policy}, actual_network)
            if not permitted:
                raise ValueError(f"Docker network rejected by scope: {reason}")
        else:
            network_policy = {"mode": "none", "deny_host_network": True,
                              "egress_allowlist": [], "lab_network_name": None,
                              "lab_target_services": []}

        docker_network = "none" if network_policy["mode"] == "none" else network_policy["lab_network_name"]
        command = [self.docker_binary, "run", "--rm", "-i", "--network", docker_network,
                   "--memory", self.memory_limit, "--cpus", self.cpu_limit,
                   "--pids-limit", "128", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--user", "65534:65534",
                   "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,uid=65534,gid=65534"]
        if constraints is not None:
            snapshot = json.dumps(constraints, separators=(",", ":"), ensure_ascii=True)
            command.extend(["--env", f"ARTEX_SCOPE_SNAPSHOT={snapshot}"])
        if network_policy["mode"] == "internal_lab":
            command.extend(["--label", "artex.role=sandbox"])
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
