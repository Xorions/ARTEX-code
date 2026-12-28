"""Unit coverage for scope enforcement, output parsing and sandbox setup."""

import json
import subprocess
import threading
import time
from dataclasses import replace
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.agents.state import ActionStatus, Intent, IntentType
from src.harness.egress_proxy import render_squid_config
from src.harness.guardrails import (
    DockerNetworkState,
    EGRESS_NETWORK_NAME,
    EGRESS_PROXY_URL,
    ScopeConfigurationError,
    evaluate_intent,
    load_scope,
    scope_constraints_snapshot,
    validate_network,
)
from src.harness.output_parser import error_signature, parse_execution_result, parse_outputs, truncate_output
from src.harness.sandbox_manager import SandboxManager, resolve_tools_sdk_host_path


@pytest.fixture
def scope() -> dict:
    return {
        "version": 1,
        "engagement": {"name": "test", "authorized_by": "tester", "authorization_ref": "auth.pdf",
                       "start_date": "2026-12-01", "end_date": "2026-12-31"},
        "targets": {"allowed": [{"type": "domain", "value": "*.example.test"},
                                 {"type": "cidr", "value": "192.0.2.0/24"}],
                    "denied": [{"type": "domain", "value": "admin.example.test"}]},
        "actions": {"allowed": ["recon", "scan"], "denied": []},
        "http_policy": {"allowed_methods": ["GET", "HEAD", "OPTIONS"],
                        "follow_redirects": True, "max_redirects": 3},
        "rate_limits": {"requests_per_second": 5, "max_concurrent_connections": 10},
        "sandbox_network": {"egress_allowlist": ["*.example.test"], "deny_host_network": True},
        "escalation": {"on_circuit_breaker_trip": "pause_and_notify", "notify_channel": "review"},
    }


@pytest.fixture
def isolated_network() -> DockerNetworkState:
    return DockerNetworkState("none", True, (), True)


def evaluate(scope: dict, intent: Intent | None = None, target: str = "api.example.test", **kwargs):
    return evaluate_intent(intent or Intent(target_asset_id="asset"), target, scope,
                           kwargs.pop("network", DockerNetworkState("none", True, (), True)), **kwargs)


def test_target_denied_always_wins_even_when_allowed(scope: dict, isolated_network: DockerNetworkState) -> None:
    # Make the denied domain also match a broad allowed wildcard.
    decision = evaluate(scope, target="admin.example.test", network=isolated_network)
    assert not decision.allowed
    assert decision.step == 2
    assert decision.action_status is ActionStatus.SCOPE_REJECTED


def test_action_denied_always_wins_even_when_allowed(scope: dict, isolated_network: DockerNetworkState) -> None:
    scope["actions"]["denied"] = ["recon"]
    decision = evaluate(scope, network=isolated_network)
    assert not decision.allowed
    assert decision.step == 4


def test_target_matching_supports_wildcard_and_cidr(scope: dict, isolated_network: DockerNetworkState) -> None:
    assert evaluate(scope, target="192.0.2.13", network=isolated_network).allowed
    assert not evaluate(scope, target="198.51.100.2", network=isolated_network).allowed


def test_evaluation_uses_required_eight_step_sequence(scope: dict, isolated_network: DockerNetworkState) -> None:
    calls: list[dict] = []
    decision = evaluate(scope, network=isolated_network, rate_limiter=calls.append)
    assert decision.allowed and decision.step == 8
    assert calls == [scope["rate_limits"]]
    assert evaluate(scope, today=date(2027, 1, 1), network=isolated_network).step == 1
    assert evaluate(scope, target="outside.invalid", network=isolated_network).step == 3
    scope["actions"]["allowed"] = ["scan"]
    decision = evaluate(scope, network=isolated_network)
    assert decision.step == 5
    assert "allowed actions: scan" in decision.reason


def test_out_of_scope_target_rejection_names_allowed_targets(scope: dict, isolated_network: DockerNetworkState) -> None:
    decision = evaluate(scope, target="172.20.0.2", network=isolated_network)
    assert not decision.allowed
    assert "Target '172.20.0.2'" in decision.reason
    assert "domain:*.example.test" in decision.reason
    assert "original in-scope hostname" in decision.reason


def test_rate_limit_runs_before_network_validation(scope: dict) -> None:
    called: list[bool] = []
    decision = evaluate(scope, network=None, rate_limiter=lambda _: called.append(True))
    assert called == [True]
    assert not decision.allowed and decision.step == 7


def test_invalid_network_configuration_is_rejected(scope: dict) -> None:
    cases = [
        None,
        DockerNetworkState("host", True, (), True),
        DockerNetworkState("bridge", False, ("*.example.test",), True),
        DockerNetworkState("bridge", True, ("*",), True),
        DockerNetworkState("bridge", True, ("*.example.test",), False),
    ]
    for actual in cases:
        valid, _ = validate_network(scope, actual)
        assert not valid


def test_enforced_internal_lab_network_and_deny_all_network_are_accepted(scope: dict) -> None:
    scope["sandbox_network"].update({"mode": "internal_lab", "lab_network_name": "artex-lab",
                                     "lab_target_services": ["juice-shop"]})
    state = DockerNetworkState("internal_lab", True, (), True, True, "artex-lab",
                               ("juice-shop", "artex-sandbox"), ("172.20.0.0/16",))
    assert validate_network(scope, state)[0]
    assert not validate_network(scope, DockerNetworkState("bridge", True, (), True))[0]
    assert not validate_network(scope, DockerNetworkState("internal_lab", True, (), True,
                                                           False, "artex-lab",
                                                           ("juice-shop",), ("172.20.0.0/16",)))[0]
    assert not validate_network(scope, DockerNetworkState("internal_lab", True, (), True,
                                                           True, "artex-lab",
                                                           ("juice-shop", "unlisted-service"), ("172.20.0.0/16",)))[0]
    scope["sandbox_network"].update({"mode": "none", "lab_network_name": None,
                                     "lab_target_services": []})
    assert validate_network(scope, DockerNetworkState("none", True, (), True))[0]


def test_scoped_egress_policy_is_domain_only_and_rejects_private_hosts(scope: dict) -> None:
    from src.harness.guardrails import validate_sandbox_network_policy

    scope["targets"] = {"allowed": [{"type": "domain", "value": "*.example.com"}], "denied": []}
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    assert validate_sandbox_network_policy(policy, scope["targets"])["mode"] == "scoped_egress"
    for unsafe_host in ("127.0.0.1", "10.2.3.4", "172.16.0.1", "192.168.1.2",
                        "169.254.169.254", "8.8.8.8", "localhost", "metadata.google.internal",
                        "node.local", "*.com"):
        targets = {"allowed": [{"type": "domain", "value": unsafe_host}], "denied": []}
        with pytest.raises(ScopeConfigurationError, match="private IPs"):
            validate_sandbox_network_policy(policy, targets)
    private_range = {"allowed": [{"type": "cidr", "value": "10.0.0.0/8"}], "denied": []}
    with pytest.raises(ScopeConfigurationError):
        validate_sandbox_network_policy(policy, private_range)


def test_scoped_egress_never_accepts_unrestricted_network(scope: dict) -> None:
    scope["targets"] = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    scope["sandbox_network"] = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    valid, reason = validate_network(scope, DockerNetworkState("bridge", True, (), True))
    assert not valid and "proxy/firewall" in reason
    verified = DockerNetworkState(
        network_mode="scoped_egress", deny_host_network=True,
        egress_allowlist=("api.example.com",), policy_enforced=True,
        internal=True, network_name=EGRESS_NETWORK_NAME,
        connected_services=("egress-proxy",), proxy_url=EGRESS_PROXY_URL)
    assert validate_network(scope, verified)[0]
    assert not validate_network(scope, replace(verified, internal=False))[0]
    assert not validate_network(scope, replace(verified, proxy_url=None))[0]
    assert not validate_network(scope, replace(verified, policy_enforced=False))[0]
    assert not validate_network(scope, replace(verified, network_name="artex-lab"))[0]
    assert not validate_network(scope, replace(verified, connected_services=("artex-sandbox",)))[0]
    assert not validate_network(scope, replace(verified, connected_services=("egress-proxy", "extra")))[0]
    assert not validate_network(scope, replace(verified, egress_allowlist=()))[0]
    assert not validate_network(scope, replace(verified, egress_allowlist=("evil.example.com",)))[0]


def test_scope_loader_requires_authorization_dates_and_secure_network(tmp_path: Path, scope: dict) -> None:
    import yaml

    auth_file = tmp_path / "auth.pdf"
    auth_file.write_text("authorized", encoding="utf-8")
    scope["engagement"]["authorization_ref"] = str(auth_file)
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope), encoding="utf-8")
    assert load_scope(tmp_path / "scope.yaml", date(2026, 12, 15))["version"] == 1
    assert load_scope(tmp_path / "scope.yaml", date(2026, 12, 31))["version"] == 1
    with pytest.raises(ScopeConfigurationError):
        load_scope(tmp_path / "scope.yaml", date(2027, 1, 1))
    scope["sandbox_network"]["deny_host_network"] = False
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope), encoding="utf-8")
    with pytest.raises(ScopeConfigurationError):
        load_scope(tmp_path / "scope.yaml", date(2026, 12, 15))


def test_scope_loader_rejects_missing_authorization_ref(tmp_path: Path, scope: dict) -> None:
    import yaml
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope), encoding="utf-8")
    with pytest.raises(ScopeConfigurationError):
        load_scope(tmp_path / "scope.yaml", date(2026, 12, 15))


@pytest.mark.parametrize("policy", [
    {"allowed_methods": [], "follow_redirects": True, "max_redirects": 3},
    {"allowed_methods": ["TRACE"], "follow_redirects": True, "max_redirects": 3},
    {"allowed_methods": ["GET", "get"], "follow_redirects": True, "max_redirects": 3},
    {"allowed_methods": ["GET"], "follow_redirects": "yes", "max_redirects": 3},
    {"allowed_methods": ["GET"], "follow_redirects": True, "max_redirects": 11},
])
def test_guardrails_reject_invalid_http_policy(scope: dict, policy: dict) -> None:
    scope["http_policy"] = policy
    decision = evaluate(scope)
    assert not decision.allowed and decision.step == 5


def test_guardrails_reject_malformed_intent_http_scope_snapshot(scope: dict) -> None:
    intent = Intent(target_asset_id="asset", constraints={"http_policy": {"allowed_methods": ["TRACE"]}})
    decision = evaluate(scope, intent=intent)
    assert not decision.allowed and decision.step == 5


def test_scope_snapshot_is_forwardable_and_cannot_broaden_policy(scope: dict) -> None:
    constraints = scope_constraints_snapshot(scope)
    intent = Intent(target_asset_id="asset", constraints=constraints)
    assert evaluate(scope, intent=intent).allowed
    broadened = {**constraints, "http_policy": {"allowed_methods": ["DELETE"],
                "follow_redirects": True, "max_redirects": 3}}
    decision = evaluate(scope, intent=Intent(target_asset_id="asset", constraints=broadened))
    assert not decision.allowed and decision.step == 5
    widened_targets = {**constraints, "targets": {"allowed": [{"type": "domain", "value": "*"}], "denied": []}}
    decision = evaluate(scope, intent=Intent(target_asset_id="asset", constraints=widened_targets))
    assert not decision.allowed and decision.step == 5


def test_output_is_truncated_to_last_2000_characters() -> None:
    output = "x" * 2100 + "TAIL"
    stdout, stderr = parse_outputs(output, "y" * 2001)
    assert len(stdout) == len(stderr) == 2000
    assert stdout.endswith("TAIL")
    assert stderr == "y" * 2000
    assert truncate_output(None) == ""
    with pytest.raises(ValueError):
        truncate_output("a", -1)


def test_error_signatures_are_deterministic_and_rule_based() -> None:
    assert error_signature(TimeoutError(), "web.fetch") == "TimeoutError:web.fetch"
    assert error_signature("ValueError", "nmap") == "ValueError:nmap"
    assert error_signature(command="nmap -sV", exit_code=2) == "NmapExitError:2"
    assert error_signature(stderr="connection timed out", tool_name="nmap") == "ConnectionTimeout:nmap"
    assert error_signature(stderr="connection refused") == "ConnectionRefused:cli"
    assert error_signature() is None


def test_parse_execution_result_truncates_streams_and_normalizes_cli_error() -> None:
    parsed = parse_execution_result(SimpleNamespace(stdout="a" * 2100, stderr="bad", returncode=2,
                                                   args="nmap -sV"))
    assert len(parsed["stdout_truncated"]) == 2000
    assert parsed["error_signature"] == "NmapExitError:2"


def test_sandbox_manager_reports_isolated_network_and_builds_restricted_run(monkeypatch, tmp_path: Path) -> None:
    script = tmp_path / "worker.py"
    script.write_text("print('ok')", encoding="utf-8")
    sdk_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    manager = SandboxManager(host_tools_sdk_path=sdk_path)
    observed: dict = {}
    constraints = {"http_policy": {"allowed_methods": ["GET"], "follow_redirects": False,
                                   "max_redirects": 0},
                   "targets": {"allowed": [{"type": "domain", "value": "*.example.test"}], "denied": []},
                   "sandbox_network": {"mode": "none", "deny_host_network": True,
                                       "egress_allowlist": []}}

    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
            return SimpleNamespace(returncode=0, stdout='[{"Name":"none","Driver":"null"}]', stderr="")
        observed["command"] = command
        observed["input"] = kwargs["input"]
        envarg = next(arg for arg in command if arg.startswith("ARTEX_SCOPE_SNAPSHOT="))
        observed["snapshot"] = json.loads(envarg.split("=", 1)[1])
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    assert manager.network_state().network_mode == "none"
    result = manager.run_script(script, constraints=constraints)
    assert result.returncode == 0
    assert "--network" in observed["command"] and observed["command"][observed["command"].index("--network") + 1] == "none"
    assert "--cap-drop" in observed["command"]
    assert "--read-only" in observed["command"]
    mount = observed["command"][observed["command"].index("--mount") + 1]
    assert mount == f"type=bind,source={sdk_path.resolve()},target=/opt/tools_sdk,readonly"
    assert "-i" in observed["command"]
    assert observed["input"] == "print('ok')"
    assert observed["snapshot"] == constraints


def test_sandbox_manager_reports_timeout(monkeypatch, tmp_path: Path) -> None:
    import subprocess
    script = tmp_path / "worker.py"
    script.write_text("pass", encoding="utf-8")

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 1, output="partial", stderr="timeout")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    sdk_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    result = SandboxManager(host_tools_sdk_path=sdk_path).run_script(script)
    assert result.timed_out
    assert result.returncode == -1
    assert result.stdout == "partial"


def test_sandbox_manager_inspects_internal_lab_before_launch(monkeypatch, tmp_path: Path) -> None:
    import json as json_module

    script = tmp_path / "worker.py"
    script.write_text("print('lab')", encoding="utf-8")
    observed: list[list[str]] = []
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    def fake_run(command, **kwargs):
        observed.append(command)
        if command[1] in {"network", "inspect"}:
            assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stdout=json_module.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"target-id": {"IPv4Address": "172.20.0.2/16"}}
            }]), stderr="")
        if command[1] == "inspect":
            return SimpleNamespace(returncode=0, stdout=json_module.dumps([{
                "Config": {"Labels": {"com.docker.compose.service": "juice-shop"}}
            }]), stderr="")
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    sdk_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    manager = SandboxManager(host_tools_sdk_path=sdk_path)
    state = manager.network_state(policy)
    assert state.internal and state.connected_services == ("juice-shop",)
    assert state.lab_subnets == ("172.20.0.0/16",)
    constraints = {"http_policy": {"allowed_methods": ["GET"], "follow_redirects": False,
                                   "max_redirects": 0},
                   "targets": {"allowed": [{"type": "domain", "value": "juice-shop"}], "denied": []},
                   "sandbox_network": policy}
    manager.run_script(script, constraints=constraints)
    launch = observed[-1]
    assert launch[launch.index("--network") + 1] == "artex-lab"
    assert launch[launch.index("--label") + 1] == "artex.role=sandbox"


def test_sandbox_manager_tolerates_missing_compose_labels_for_named_lab_service(monkeypatch) -> None:
    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"container-id": {"IPv4Address": "172.20.0.2/16"}},
            }]))
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": "/artex-lite-juice-shop-1", "Config": {"Labels": None},
        }]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    state = SandboxManager().network_state(policy)

    assert state.connected_services == ("juice-shop",)
    assert state.lab_subnets == ("172.20.0.0/16",)


def test_sandbox_manager_rejects_malformed_non_mapping_labels(monkeypatch) -> None:
    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"container-id": {"IPv4Address": "172.20.0.2/16"}},
            }]))
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": "/artex-lite-juice-shop-1", "Config": {"Labels": ["invalid"]},
        }]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}
    with pytest.raises(RuntimeError, match="Config.Labels must be a mapping with string keys"):
        SandboxManager().network_state(policy)


def test_sandbox_manager_ignores_malformed_unrelated_label_value(monkeypatch) -> None:
    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"container-id": {"IPv4Address": "172.20.0.2/16"}},
            }]))
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": "/artex-lite-juice-shop-1", "Config": {"Labels": {
                "com.docker.compose.service": "juice-shop", "unrelated.label": None,
            }},
        }]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    state = SandboxManager().network_state(policy)

    assert state.connected_services == ("juice-shop",)


def test_sandbox_manager_ignores_only_disappeared_sandbox_container(monkeypatch) -> None:
    network_snapshots = [
        {"Name": "artex-lab", "Driver": "bridge", "Internal": True,
         "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
         "Containers": {"target-id": {"IPv4Address": "172.20.0.2/16"}, "sandbox-id": {}}},
        {"Name": "artex-lab", "Driver": "bridge", "Internal": True,
         "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
         "Containers": {"target-id": {"IPv4Address": "172.20.0.2/16"}}},
    ]

    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            snapshot = network_snapshots.pop(0)
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([snapshot]))
        if command[2] == "sandbox-id":
            return SimpleNamespace(returncode=1, stderr="No such container: sandbox-id", stdout="")
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": "/artex-juice-shop-1", "Config": {"Labels": {
                "com.docker.compose.service": "juice-shop",
            }},
        }]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    state = SandboxManager().network_state(policy)

    assert state.connected_services == ("juice-shop",)


def test_sandbox_manager_does_not_ignore_new_container_during_inspect_race(monkeypatch) -> None:
    snapshots = [
        {"Name": "artex-lab", "Driver": "bridge", "Internal": True,
         "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]}, "Containers": {"sandbox-id": {}}},
        {"Name": "artex-lab", "Driver": "bridge", "Internal": True,
         "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
         "Containers": {"sandbox-id": {}, "foreign-id": {}}},
    ]

    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([snapshots.pop(0)]))
        return SimpleNamespace(returncode=1, stderr="No such container: sandbox-id", stdout="")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    with pytest.raises(RuntimeError, match="Unable to verify a service attached"):
        SandboxManager().network_state(policy)


def test_sandbox_manager_allows_runner_labeled_sandbox_container(monkeypatch) -> None:
    containers = {
        "target-id": {"IPv4Address": "172.20.0.2/16"},
        "worker-id": {},
    }

    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": containers,
            }]))
        container_id = command[2]
        if container_id == "target-id":
            inspected = {"Name": "/artex-juice-shop-1",
                         "Config": {"Labels": {"com.docker.compose.service": "juice-shop"}}}
        else:
            inspected = {"Name": "/artex-worker-123",
                         "Config": {"Labels": {"artex.role": "sandbox"}}}
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([inspected]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    state = SandboxManager().network_state(policy)

    assert set(state.connected_services) == {"juice-shop", "artex-sandbox"}
    assert validate_network({"sandbox_network": policy}, state)[0]


def test_sandbox_manager_reports_foreign_service_name_and_labels(monkeypatch) -> None:
    containers = {
        "target-id": {"IPv4Address": "172.20.0.2/16"},
        "foreign-id": {},
    }

    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": containers,
            }]))
        container_id = command[2]
        service = "juice-shop" if container_id == "target-id" else "redis"
        name = "/artex-juice-shop-1" if service == "juice-shop" else "/unapproved-redis-1"
        inspected = {"Name": name,
                     "Config": {"Labels": {"com.docker.compose.service": service}}}
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([inspected]))

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    with pytest.raises(RuntimeError) as exc:
        SandboxManager().network_state(policy)

    assert "An out-of-scope service is attached" in str(exc.value)
    assert "container=/unapproved-redis-1" in str(exc.value)
    assert "service=redis" in str(exc.value)
    assert '"com.docker.compose.service": "redis"' in str(exc.value)


@pytest.mark.parametrize("mode", ["none", "internal_lab", "labels"])
def test_docker_json_errors_include_original_cause(monkeypatch, mode: str) -> None:
    def fake_run(command, **kwargs):
        assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
        if mode == "labels" and command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"target-id": {"IPv4Address": "172.20.0.2/16"}},
            }]))
        return SimpleNamespace(returncode=0, stdout="not valid JSON")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    manager = SandboxManager()
    policy = {"mode": "none", "deny_host_network": True, "egress_allowlist": []}
    if mode != "none":
        policy.update(mode="internal_lab", lab_network_name="artex-lab", lab_target_services=["juice-shop"])
    with pytest.raises(RuntimeError, match="Expecting value: line 1 column 1"):
        manager.network_state(policy)


@pytest.mark.parametrize("mode", ["none", "internal_lab"])
def test_network_inspect_rejects_valid_json_with_wrong_shape(monkeypatch, mode: str) -> None:
    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout='{"Name":"artex-lab"}',
                                                               stderr=""))
    policy = {"mode": mode, "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}

    with pytest.raises(RuntimeError, match="expected a non-empty Docker network object list"):
        SandboxManager().network_state(policy)


@pytest.mark.parametrize("mode", ["none", "internal_lab"])
@pytest.mark.parametrize(("stderr", "stdout", "detail"), [
    ("  daemon unavailable\n", "other output", "daemon unavailable"),
    ("  \n", "  network not found\n", "network not found"),
])
def test_network_inspect_failure_includes_docker_output(monkeypatch, mode, stderr, stdout, detail) -> None:
    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=1, stderr=stderr, stdout=stdout))
    policy = {"mode": mode, "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}
    with pytest.raises(RuntimeError) as exc:
        SandboxManager().network_state(policy)
    assert str(exc.value).endswith(f": {detail}")


def test_container_inspect_failure_includes_docker_stderr(monkeypatch) -> None:
    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "artex-lab", "Driver": "bridge", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]},
                "Containers": {"target-id": {}},
            }]))
        return SimpleNamespace(returncode=1, stderr="  No such container: target-id\n", stdout="")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "internal_lab", "deny_host_network": True, "egress_allowlist": [],
              "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]}
    with pytest.raises(RuntimeError) as exc:
        SandboxManager().network_state(policy)
    assert str(exc.value) == (
        "Unable to verify a service attached to the lab network "
        "(container_id=target-id): No such container: target-id"
    )


def test_tools_sdk_path_uses_override_and_local_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sdk_override = tmp_path / "sdk"
    sdk_override.mkdir()
    monkeypatch.setenv("HOST_TOOLS_SDK_PATH", str(sdk_override))
    monkeypatch.setenv("ARTEX_DOCKER_IN_DOCKER", "1")
    assert resolve_tools_sdk_host_path() == sdk_override.resolve()
    assert resolve_tools_sdk_host_path(sdk_override) == sdk_override.resolve()
    local_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    monkeypatch.delenv("HOST_TOOLS_SDK_PATH")
    assert resolve_tools_sdk_host_path() == local_path.resolve()
    with pytest.raises(FileNotFoundError, match="HOST_TOOLS_SDK_PATH"):
        resolve_tools_sdk_host_path(tmp_path / "missing")


def test_scoped_egress_manager_fails_closed_without_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    sdk_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    manager = SandboxManager(host_tools_sdk_path=sdk_path)
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "example.com"}], "denied": []}
    monkeypatch.setattr(
        "src.harness.sandbox_manager.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stderr="Error response from daemon: network artex-egress not found", stdout=""))
    with pytest.raises(RuntimeError, match="Unable to inspect configured Docker egress network"):
        manager.network_state(policy, targets)


def test_sandbox_manager_verifies_egress_proxy_and_injects_proxy_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = tmp_path / "worker.py"
    script.write_text("print('egress')", encoding="utf-8")
    sdk_path = Path(__file__).resolve().parents[1] / "sandbox_env" / "tools_sdk"
    manager = SandboxManager(host_tools_sdk_path=sdk_path)
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    expected_config = render_squid_config({"sandbox_network": policy, "targets": targets})
    observed: list[list[str]] = []

    def fake_run(command, **kwargs):
        observed.append(command)
        if command[1:3] == ["network", "inspect"]:
            assert command[3] == EGRESS_NETWORK_NAME
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": EGRESS_NETWORK_NAME, "Driver": "bridge", "Internal": True,
                "Containers": {"proxy-id": {}},
            }]))
        if command[1] == "inspect":
            assert command[2] == "proxy-id"
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "/artex-egress-proxy-1",
                "State": {"Running": True},
                "Config": {"Labels": {
                    "artex.role": "egress-proxy",
                    "com.docker.compose.service": "egress-proxy",
                }},
            }]))
        if command[1:3] == ["exec", "proxy-id"]:
            assert command[3:] == ["cat", "/etc/squid/squid.conf"]
            return SimpleNamespace(returncode=0, stderr="", stdout=expected_config)
        return SimpleNamespace(returncode=0, stderr="", stdout="ok")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    state = manager.network_state(policy, targets)
    assert state.network_mode == "scoped_egress"
    assert state.internal is True
    assert state.proxy_url == EGRESS_PROXY_URL
    assert state.connected_services == ("egress-proxy",)
    constraints = {
        "http_policy": {"allowed_methods": ["GET"], "follow_redirects": False, "max_redirects": 0},
        "targets": targets, "sandbox_network": policy,
    }
    result = manager.run_script(script, constraints=constraints)
    assert result.returncode == 0
    launch = observed[-1]
    assert launch[launch.index("--network") + 1] == EGRESS_NETWORK_NAME
    assert launch[launch.index("--label") + 1] == "artex.role=sandbox"
    env_args = [launch[index + 1] for index, item in enumerate(launch) if item == "--env"]
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert f"{key}={EGRESS_PROXY_URL}" in env_args
    assert "NO_PROXY=" in env_args and "no_proxy=" in env_args


def test_sandbox_manager_rejects_egress_proxy_config_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        if command[1:3] == ["network", "inspect"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": EGRESS_NETWORK_NAME, "Driver": "bridge", "Internal": True,
                "Containers": {"proxy-id": {}},
            }]))
        if command[1] == "inspect":
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "/artex-egress-proxy-1", "State": {"Running": True},
                "Config": {"Labels": {"artex.role": "egress-proxy"}},
            }]))
        if command[1:3] == ["exec", "proxy-id"]:
            return SimpleNamespace(returncode=0, stderr="", stdout="http_access allow all\n")
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    with pytest.raises(RuntimeError, match="does not match the current scope"):
        SandboxManager().network_state(policy, targets)


def test_sandbox_manager_rejects_non_internal_egress_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "src.harness.sandbox_manager.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": EGRESS_NETWORK_NAME, "Driver": "bridge", "Internal": False,
            "Containers": {"proxy-id": {}},
        }])))
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    with pytest.raises(RuntimeError, match="dedicated internal Docker bridge"):
        SandboxManager().network_state(policy, targets)


def test_sandbox_manager_rejects_egress_network_without_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "src.harness.sandbox_manager.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
            "Name": EGRESS_NETWORK_NAME, "Driver": "bridge", "Internal": True,
            "Containers": {},
        }])))
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    with pytest.raises(RuntimeError, match="not attached to the egress network"):
        SandboxManager().network_state(policy, targets)


def test_egress_verification_uses_30s_timeout_and_retries_timeout_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    expected_config = render_squid_config({"sandbox_network": policy, "targets": targets})
    timeouts: list[int | float | None] = []
    network_attempts = 0

    def fake_run(command, **kwargs):
        nonlocal network_attempts
        timeouts.append(kwargs["timeout"])
        if command[1:] == ["network", "inspect", EGRESS_NETWORK_NAME]:
            network_attempts += 1
            if network_attempts == 1:
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": EGRESS_NETWORK_NAME, "Driver": "bridge", "Internal": True,
                "Containers": {"proxy-id": {}},
            }]))
        if command[1] == "inspect":
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{
                "Name": "/artex-egress-proxy-1", "State": {"Running": True},
                "Config": {"Labels": {"artex.role": "egress-proxy"}},
            }]))
        if command[1:3] == ["exec", "proxy-id"]:
            return SimpleNamespace(returncode=0, stderr="", stdout=expected_config)
        raise AssertionError(f"unexpected command: {command}")

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    state = SandboxManager().network_state(policy, targets)

    assert state.network_mode == "scoped_egress"
    assert network_attempts == 2
    assert timeouts == [30, 30, 30, 30]


def test_egress_verification_fails_closed_after_retried_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    timeouts: list[int | float | None] = []

    def fake_run(command, **kwargs):
        timeouts.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    policy = {"mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True}
    targets = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    with pytest.raises(RuntimeError, match="timed out after 30 seconds.*retried once"):
        SandboxManager().network_state(policy, targets)
    assert timeouts == [30, 30]


def test_parallel_network_verification_is_serialized(monkeypatch: pytest.MonkeyPatch) -> None:
    active = 0
    max_active = 0
    active_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def fake_run(command, **kwargs):
        nonlocal active, max_active
        with active_lock:
            active += 1
            max_active = max(max_active, active)
        try:
            time.sleep(0.05)
            return SimpleNamespace(returncode=0, stderr="",
                                   stdout='[{"Name":"none","Driver":"null"}]')
        finally:
            with active_lock:
                active -= 1

    monkeypatch.setattr("src.harness.sandbox_manager.subprocess.run", fake_run)
    results: list[str] = []
    errors: list[Exception] = []

    def verify() -> None:
        try:
            barrier.wait(timeout=5)
            results.append(SandboxManager().network_state().network_mode)
        except Exception as exc:  # pragma: no cover - surfaced by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=verify) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert errors == []
    assert results == ["none", "none"]
    assert max_active == 1
