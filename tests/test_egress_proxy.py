"""Tests for the scope-derived Squid allowlist renderer."""

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from src.harness.egress_proxy import main, render_squid_config
from src.harness.guardrails import ScopeConfigurationError


def _egress_scope() -> dict:
    today = date.today()
    return {
        "version": 1,
        "engagement": {
            "name": "egress-test",
            "authorized_by": "test-authority",
            "authorization_ref": "authorization.pdf",
            "start_date": (today - timedelta(days=1)).isoformat(),
            "end_date": (today + timedelta(days=2)).isoformat(),
        },
        "targets": {
            "allowed": [
                {"type": "domain", "value": "*.example.com"},
                {"type": "domain", "value": "api.example.org"},
            ],
            "denied": [
                {"type": "domain", "value": "admin.example.com"},
                {"type": "cidr", "value": "10.0.0.0/8"},
            ],
        },
        "actions": {"allowed": ["recon", "scan"], "denied": ["exploit_execute", "dos"]},
        "http_policy": {"allowed_methods": ["GET", "HEAD"], "follow_redirects": True,
                        "max_redirects": 2},
        "rate_limits": {"requests_per_second": 2, "max_concurrent_connections": 4},
        "sandbox_network": {"mode": "scoped_egress", "egress_allowlist": [],
                            "deny_host_network": True},
        "escalation": {"on_circuit_breaker_trip": "pause_and_notify", "notify_channel": "review"},
    }


def test_render_squid_config_uses_scope_allowlist_and_denies_everything_else() -> None:
    config = render_squid_config(_egress_scope())

    assert "http_port 3128" in config
    assert r"acl artex_allowed dstdom_regex -i ^.+\.example\.com$" in config
    assert r"acl artex_allowed dstdom_regex -i ^api\.example\.org$" in config
    assert r"acl artex_denied_domains dstdom_regex -i ^admin\.example\.com$" in config
    assert "acl artex_denied_nets dst " in config
    assert "127.0.0.0/8" in config and "169.254.0.0/16" in config
    assert "10.0.0.0/8" in config
    assert "acl artex_denied_nets6 dst " in config
    assert "http_access deny artex_denied_nets" in config
    assert "http_access deny artex_denied_nets6" in config
    assert "http_access deny artex_denied_domains" in config
    assert "http_access allow artex_allowed" in config
    assert config.rstrip().endswith("http_access deny all")
    assert config.index("http_access deny artex_denied_domains") < config.index(
        "http_access allow artex_allowed")
    assert config.index("http_access allow artex_allowed") < config.index("http_access deny all")


def test_render_squid_config_requires_scoped_egress_and_public_targets() -> None:
    internal = _egress_scope()
    internal["sandbox_network"] = {
        "mode": "internal_lab", "lab_network_name": "artex-lab",
        "lab_target_services": ["juice-shop"], "egress_allowlist": [],
        "deny_host_network": True,
    }
    with pytest.raises(ScopeConfigurationError, match="scoped_egress"):
        render_squid_config(internal)

    private = _egress_scope()
    private["targets"]["allowed"] = [{"type": "domain", "value": "10.0.0.1"}]
    with pytest.raises(ScopeConfigurationError, match="private IPs"):
        render_squid_config(private)


def test_cli_renders_config_from_valid_scope_file(tmp_path: Path) -> None:
    scope_path = tmp_path / "config" / "scope.yaml"
    scope_path.parent.mkdir(parents=True)
    (tmp_path / "authorization.pdf").write_text("authorized", encoding="utf-8")
    scope_path.write_text(yaml.safe_dump(_egress_scope(), sort_keys=False), encoding="utf-8")
    output_path = tmp_path / "config" / "generated" / "squid.conf"

    assert main(["--scope", str(scope_path), "--output", str(output_path)]) == 0
    rendered = output_path.read_text(encoding="utf-8")
    assert rendered == render_squid_config(_egress_scope())
    assert main(["--scope", str(scope_path), "--check"]) == 0
    assert main(["--scope", str(tmp_path / "missing.yaml"), "--output", str(output_path)]) == 2
