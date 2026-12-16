"""Run worker scripts in isolated, resource-limited Docker containers."""

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from src.harness.guardrails import DockerNetworkState, validate_http_policy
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
                 memory_limit: str = "512m", cpu_limit: str = "1.0") -> None:
        """Configure Docker CLI and conservative container resource limits."""
        if not image or not memory_limit or not cpu_limit:
            raise ValueError("image and resource limits must be non-empty")
        self.image = image
        self.docker_binary = docker_binary
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit

    def network_state(self) -> DockerNetworkState:
        """Inspect Docker's built-in null network and report its observed controls."""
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

    def run_script(self, script: str | Path, timeout_seconds: int = 120,
                   extra_args: Sequence[str] = (),
                   constraints: dict[str, Any] | None = None) -> SandboxResult:
        """Run a Python script with an optional read-only Intent scope snapshot.

        Args:
            script: Existing worker Python script to mount read-only.
            timeout_seconds: Maximum container runtime in seconds.
            extra_args: Additional arguments passed to the script.
            constraints: Serialized ``Intent.constraints`` snapshot. When
                supplied it must include ``http_policy`` and ``targets`` with
                allowed/denied lists; it is written to a temporary JSON file,
                mounted read-only at ``/run/artex/scope.json`` and exposed via
                ``ARTEX_SCOPE_SNAPSHOT_PATH``.

        Returns:
            A ``SandboxResult`` with process status, truncated output, and
            elapsed milliseconds.

        Raises:
            FileNotFoundError: If the worker script does not exist.
            ValueError: If timeout or scope snapshot is invalid.

        Example:
            ``manager.run_script("worker.py", constraints=intent.constraints)``
        """
        script_path = Path(script).resolve()
        if not script_path.is_file():
            raise FileNotFoundError(script_path)
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if constraints is not None:
            policy = constraints.get("http_policy")
            targets = constraints.get("targets")
            if not isinstance(policy, dict) or not isinstance(targets, dict):
                raise ValueError("constraints must include http_policy and targets mappings")
            validate_http_policy(policy)
            if (not isinstance(targets.get("allowed"), list) or not targets["allowed"]
                    or not isinstance(targets.get("denied"), list)):
                raise ValueError("constraints.targets must contain allowed and denied lists")
        import time
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="artex-scope-") as snapshot_dir:
            command = [self.docker_binary, "run", "--rm", "--network", "none",
                       "--memory", self.memory_limit, "--cpus", self.cpu_limit,
                       "--pids-limit", "128", "--read-only", "--cap-drop", "ALL",
                       "--security-opt", "no-new-privileges", "--user", "65534:65534",
                       "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,uid=65534,gid=65534",
                       "--mount", f"type=bind,src={script_path},dst=/workspace/worker.py,readonly"]
            if constraints is not None:
                snapshot_file = Path(snapshot_dir) / "scope.json"
                snapshot_file.write_text(json.dumps(constraints, separators=(",", ":"), ensure_ascii=True),
                                         encoding="utf-8")
                command.extend(["--mount", f"type=bind,src={snapshot_file},dst=/run/artex/scope.json,readonly",
                                "--env", "ARTEX_SCOPE_SNAPSHOT_PATH=/run/artex/scope.json"])
            command.extend([self.image, "python", "/workspace/worker.py", *extra_args])
            try:
                completed = subprocess.run(command, capture_output=True, text=True,
                                           timeout=timeout_seconds, check=False)
                stdout, stderr = parse_outputs(completed.stdout, completed.stderr)
                return SandboxResult(completed.returncode, stdout, stderr,
                                     int((time.monotonic() - started) * 1000))
            except subprocess.TimeoutExpired as exc:
                stdout, stderr = parse_outputs(
                    exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout,
                    exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr)
                return SandboxResult(-1, stdout, stderr, int((time.monotonic() - started) * 1000), True)
