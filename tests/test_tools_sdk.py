"""Mocked unit tests for the sandbox-local Tools SDK."""

import json
import socket
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from sandbox_env.tools_sdk import artex_sdk, dns_lookup, fetch_headers, http_probe, http_request, port_scan
from sandbox_env.tools_sdk.utils import normalize_hostname, normalize_http_url, parse_ports
from sandbox_env.tools_sdk.web import HTTPRedirectHandler, ScopeViolationError


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><address addr="192.0.2.8" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="Example" version="1.2"/></port>
</ports></host></nmaprun>"""


def test_parse_ports_and_hostname_url_helpers() -> None:
    assert parse_ports("80,443,8000-8001") == [80, 443, 8000, 8001]
    assert parse_ports("80,80") == [80]
    assert normalize_hostname("Example.COM.") == "example.com"
    assert normalize_http_url("HTTPS://Example.com:443/a#part") == "https://example.com/a"
    assert normalize_http_url("http://[2001:db8::1]:8080") == "http://[2001:db8::1]:8080/"


@pytest.mark.parametrize("expression", ["", "0", "65536", "80-79", "1-1025", "80,,81", "80;id"])
def test_parse_ports_rejects_malformed_or_oversized_ranges(expression: str) -> None:
    with pytest.raises(ValueError):
        parse_ports(expression)


@pytest.mark.parametrize("host", ["", "*.example.test", "https://example.test", "example.test/path", "bad host"])
def test_normalize_hostname_rejects_non_host_values(host: str) -> None:
    with pytest.raises(ValueError):
        normalize_hostname(host)


def test_normalize_http_url_rejects_credentials_and_non_http_schemes() -> None:
    for url in ("ftp://example.test", "https://user:pass@example.test", "//example.test", "https://example.test:99999"):
        with pytest.raises(ValueError):
            normalize_http_url(url)


def test_port_scan_parses_nmap_xml_and_uses_tcp_connect_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=NMAP_XML, stderr=""))
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", run)
    result = port_scan("192.0.2.8", "80,443")
    command = run.call_args.args[0]
    assert command[1:3] == ["-sT", "-Pn"]
    assert "-sC" not in command and "--script" not in command
    assert result == {
        "host": "192.0.2.8", "status": "ok", "addresses": ["192.0.2.8"],
        "ports": [{"port": 443, "protocol": "tcp", "state": "open", "service": "https",
                   "product": "Example", "version": "1.2"}],
        "returncode": 0, "error": None,
    }


def test_port_scan_timeout_and_process_error_are_structured(monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", timeout)
    assert port_scan("scan.example.test", "80")["status"] == "timeout"

    def missing(*args, **kwargs):
        raise FileNotFoundError("nmap missing")
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", missing)
    result = port_scan("scan.example.test", "80")
    assert result["status"] == "error" and result["error"].startswith("FileNotFoundError:")


def test_port_scan_rejects_invalid_inputs_before_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock()
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", run)
    with pytest.raises(ValueError):
        port_scan("example.test", "1-5000")
    with pytest.raises(ValueError):
        port_scan("example.test", "80", timeout_seconds=121)
    assert not run.called


def test_port_scan_defaults_to_common_web_ports_including_3000(monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=NMAP_XML, stderr=""))
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", run)

    port_scan("192.0.2.8")

    command = run.call_args.args[0]
    assert command[command.index("-p") + 1] == "80,443,3000,5000,8000,8080,8443"


def test_port_scan_oversized_expression_error_guides_bounded_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = Mock()
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.subprocess.run", run)

    with pytest.raises(ValueError, match="at most 1024 distinct ports per port_scan call") as excinfo:
        port_scan("example.test", "1-5000")

    message = str(excinfo.value)
    assert "80,443,3000,5000,8000,8080,8443" in message
    assert "Split larger ranges into separate calls" in message
    assert not run.called


def test_dns_lookup_deduplicates_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 0, 0, 0)),
    ]
    resolver = Mock(return_value=records)
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.socket.getaddrinfo", resolver)
    result = dns_lookup("Example.test.")
    assert resolver.call_args.args == ("example.test", None)
    assert result["status"] == "ok"
    assert result["records"] == [
        {"family": "IPv4", "address": "192.0.2.5"},
        {"family": "IPv6", "address": "2001:db8::5"},
    ]


def test_dns_lookup_resolution_error_is_structured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sandbox_env.tools_sdk.recon.socket.getaddrinfo", Mock(side_effect=socket.gaierror("no name")))
    result = dns_lookup("missing.example.test")
    assert result["status"] == "error" and result["records"] == []


def _response(status: int = 200, headers: dict[str, str] | None = None) -> SimpleNamespace:
    return SimpleNamespace(status=status, code=status, reason="OK", headers=headers or {"Content-Type": "text/plain"}, close=Mock())


@pytest.fixture
def http_scope(monkeypatch: pytest.MonkeyPatch) -> dict:
    snapshot = {"http_policy": {"allowed_methods": ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
                                "follow_redirects": True, "max_redirects": 3},
                "targets": {"allowed": [{"type": "domain", "value": "*.example.test"}],
                            "denied": [{"type": "domain", "value": "admin.example.test"}]}}
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(snapshot))
    return snapshot


def test_http_probe_returns_status_and_headers_without_reading_body(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    response = _response(200, {"Content-Type": "text/html", "Server": "test"})
    opener = SimpleNamespace(open=Mock(return_value=response))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    result = http_probe("HTTPS://Api.Example.test:443/health#ignored", timeout_seconds=2)
    assert result["url"] == "https://api.example.test/health"
    assert result["status"] == 200 and result["headers"]["Server"] == "test"
    request = opener.open.call_args.args[0]
    assert request.get_method() == "HEAD"
    assert response.close.called


def test_http_request_handles_http_errors_and_connection_errors(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    not_found = HTTPError("https://example.test", 404, "Not Found", {"X-Error": "yes"}, None)
    opener = SimpleNamespace(open=Mock(side_effect=not_found))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    result = http_request("https://api.example.test")
    assert result["status"] == 404 and result["error"] is None
    assert result["headers"]["X-Error"] == "yes"

    opener.open.side_effect = URLError("connection refused")
    failed = http_request("https://api.example.test")
    assert failed["status"] is None and failed["error"].startswith("URLError:")


def test_http_probe_enforces_method_policy_and_fetch_headers_uses_head(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    with pytest.raises(ValueError):
        http_probe("https://api.example.test", method="TRACE")
    probe = Mock(return_value={"url": "https://api.example.test/", "status": 200,
                               "headers": {"Server": "test"}, "elapsed_ms": 1, "error": None,
                               "reason": "OK"})
    monkeypatch.setattr("sandbox_env.tools_sdk.web.http_request", probe)
    result = fetch_headers("https://api.example.test")
    probe.assert_called_once_with("https://api.example.test", method="HEAD", timeout_seconds=10.0)
    assert set(result) == {"url", "status", "headers", "elapsed_ms", "error"}


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def test_http_request_supports_all_policy_allowed_methods(monkeypatch: pytest.MonkeyPatch, http_scope: dict, method: str) -> None:
    response = _response()
    opener = SimpleNamespace(open=Mock(return_value=response))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    result = http_request("https://api.example.test/resource", method=method)
    assert result["status"] == 200
    assert opener.open.call_args.args[0].get_method() == method


def test_http_request_encodes_query_json_form_and_cookies(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    response = _response()
    opener = SimpleNamespace(open=Mock(return_value=response))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    result = http_request("https://api.example.test/items", method="POST", params={"tag": ["a", "b"]},
                          json_body={"enabled": True}, cookies={"session": "abc"})
    request = opener.open.call_args.args[0]
    assert "tag=a&tag=b" in request.full_url
    assert request.data == b'{"enabled":true}'
    assert request.get_header("Content-type") == "application/json"
    assert request.get_header("Cookie") == "session=abc"
    with pytest.raises(ValueError):
        http_request("https://api.example.test", method="POST", data="x", json_body={})


def test_http_request_requires_scope_snapshot_and_checks_method_and_initial_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARTEX_SCOPE_SNAPSHOT", raising=False)
    with pytest.raises(ScopeViolationError, match="No Intent scope snapshot"):
        http_request("https://api.example.test")
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps({
        "http_policy": {"allowed_methods": ["GET"], "follow_redirects": False, "max_redirects": 0},
        "targets": {"allowed": [{"type": "domain", "value": "*.example.test"}],
                    "denied": [{"type": "domain", "value": "admin.example.test"}]}}))
    with pytest.raises(ScopeViolationError, match="not allowed"):
        http_request("https://api.example.test", method="DELETE")
    with pytest.raises(ScopeViolationError, match="explicitly denied"):
        http_request("https://admin.example.test")
    with pytest.raises(ScopeViolationError, match="outside targets.allowed"):
        http_request("https://elsewhere.invalid")


def test_artex_sdk_build_url_and_batch_probe_use_confirmed_active_base(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    http_scope["known_http_endpoints"] = ["http://api.example.test:3000"]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    opener = SimpleNamespace(open=Mock(side_effect=[_response(200), _response(404)]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    assert artex_sdk.build_url("/rest/health") == "http://api.example.test:3000/rest/health"
    results = artex_sdk.batch_probe(["/", "/robots.txt"])

    assert [result["status"] for result in results] == [200, 404]
    assert [call.args[0].full_url for call in opener.open.call_args_list] == [
        "http://api.example.test:3000/", "http://api.example.test:3000/robots.txt"]
    assert artex_sdk.status_code_summary(results) == {
        "total": 2, "reachable": 2, "errors": 0, "by_status": {"200": 1, "404": 1}}


def test_artex_sdk_build_url_and_batch_probe_use_known_open_ports(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    http_scope["targets"]["allowed"] = [{"type": "domain", "value": "api.example.test"}]
    http_scope["known_open_ports"] = [22, 3000]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    opener = SimpleNamespace(open=Mock(side_effect=[_response(200), _response(404)]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    assert artex_sdk.build_url("/rest/health") == "http://api.example.test:3000/rest/health"
    results = artex_sdk.batch_probe(["/", "/rest/products/search"])

    assert [result["status"] for result in results] == [200, 404]
    assert [call.args[0].full_url for call in opener.open.call_args_list] == [
        "http://api.example.test:3000/", "http://api.example.test:3000/rest/products/search"]
    assert artex_sdk.status_code_summary(results) == {
        "total": 2, "reachable": 2, "errors": 0, "by_status": {"200": 1, "404": 1}}


def test_artex_sdk_build_url_prefers_confirmed_endpoint_then_https_443_then_default(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    http_scope["targets"]["allowed"] = [{"type": "domain", "value": "api.example.test"}]
    http_scope["known_open_ports"] = [443]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    assert artex_sdk.build_url("/health") == "https://api.example.test/health"

    http_scope["known_http_endpoints"] = ["http://api.example.test:8080"]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    assert artex_sdk.build_url("/health") == "http://api.example.test:8080/health"

    del http_scope["known_http_endpoints"]
    del http_scope["known_open_ports"]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    assert artex_sdk.build_url("/health") == "http://api.example.test/health"


def test_artex_sdk_batch_probe_and_summary_report_failed_urls_and_errors(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    http_scope["targets"]["allowed"] = [{"type": "domain", "value": "juice-shop"}]
    http_scope["known_open_ports"] = [3000]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    opener = SimpleNamespace(open=Mock(side_effect=[
        URLError("connection refused"), TimeoutError("timed out")]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    results = artex_sdk.batch_probe(["/", "/rest/health"])

    assert [result["url"] for result in results] == [
        "http://juice-shop:3000/", "http://juice-shop:3000/rest/health"]
    assert [result["status"] for result in results] == [None, None]
    assert results[0]["error"].startswith("URLError:")
    assert results[1]["error"].startswith("TimeoutError:")
    assert artex_sdk.status_code_summary(results) == {
        "total": 2, "reachable": 0, "errors": 2, "by_status": {},
        "failures": [
            {"method": "GET", "path": "/", "url": "http://juice-shop:3000/",
             "error": results[0]["error"]},
            {"method": "GET", "path": "/rest/health", "url": "http://juice-shop:3000/rest/health",
             "error": results[1]["error"]},
        ],
    }


def test_artex_sdk_http_wrappers_and_parsers(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    opener = SimpleNamespace(open=Mock(side_effect=[
        _response(200, {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"}),
        _response(201), _response(204),
    ]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    get_result = artex_sdk.get("http://api.example.test/products")
    post_result = artex_sdk.post("http://api.example.test/products", json_body={"name": "item"})
    head_result = artex_sdk.head("http://api.example.test/products")

    assert [get_result["status"], post_result["status"], head_result["status"]] == [200, 201, 204]
    assert [call.args[0].get_method() for call in opener.open.call_args_list] == ["GET", "POST", "HEAD"]
    assert artex_sdk.check_security_headers(get_result["headers"]) == {
        "present": ["content-security-policy", "x-content-type-options"],
        "missing": ["strict-transport-security", "x-frame-options", "referrer-policy", "permissions-policy"],
    }
    assert artex_sdk.extract_json_keys('{"id":7,"name":"item"}', ["id"]) == {"id": 7}
    assert artex_sdk.regex_match("status=200; status=404", r"status=\d+") == ["status=200", "status=404"]


def test_artex_sdk_still_rejects_out_of_scope_targets(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener",
                        lambda *args: pytest.fail("network must not open for an out-of-scope URL"))

    with pytest.raises(ScopeViolationError, match="outside targets.allowed"):
        artex_sdk.get("https://outside.invalid/")
    with pytest.raises(ValueError, match="relative"):
        artex_sdk.build_url("//outside.invalid/path", base_url="https://api.example.test")
    with pytest.raises(ValueError, match="at most 20"):
        artex_sdk.batch_probe(["/"] * 21)


def test_http_request_accepts_only_validated_internal_lab_dns_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot = {
        "http_policy": {"allowed_methods": ["GET"], "follow_redirects": False, "max_redirects": 0},
        "targets": {"allowed": [{"type": "domain", "value": "juice-shop"}], "denied": []},
        "sandbox_network": {"mode": "internal_lab", "deny_host_network": True,
                            "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]},
        "runtime_lab_subnets": ["172.20.0.0/16"],
        "runtime_lab_service_ips": [["juice-shop", "172.20.0.2"]],
        "runtime_target_aliases": [{"hostname": "juice-shop", "address": "172.20.0.2",
                                    "lab_service": "juice-shop",
                                    "network_name": "artex-lab", "subnet": "172.20.0.0/16",
                                    "source_action_log_id": "dns-action"}],
    }
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(snapshot))
    opener = SimpleNamespace(open=Mock(return_value=_response(200)))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    result = http_request("http://172.20.0.2:3000/")

    assert result["status"] == 200
    assert opener.open.call_args.args[0].full_url == "http://172.20.0.2:3000/"


@pytest.mark.parametrize("mutate", [
    lambda snapshot: snapshot["runtime_lab_subnets"].__setitem__(0, "172.21.0.0/16"),
    lambda snapshot: snapshot["runtime_target_aliases"][0].__setitem__("hostname", "outside.invalid"),
    lambda snapshot: snapshot["sandbox_network"].__setitem__("mode", "none"),
])
def test_http_request_rejects_unverified_or_non_lab_alias(monkeypatch: pytest.MonkeyPatch, mutate) -> None:
    snapshot = {
        "http_policy": {"allowed_methods": ["GET"], "follow_redirects": False, "max_redirects": 0},
        "targets": {"allowed": [{"type": "domain", "value": "juice-shop"}], "denied": []},
        "sandbox_network": {"mode": "internal_lab", "deny_host_network": True,
                            "lab_network_name": "artex-lab", "lab_target_services": ["juice-shop"]},
        "runtime_lab_subnets": ["172.20.0.0/16"],
        "runtime_lab_service_ips": [["juice-shop", "172.20.0.2"]],
        "runtime_target_aliases": [{"hostname": "juice-shop", "address": "172.20.0.2",
                                    "lab_service": "juice-shop",
                                    "network_name": "artex-lab", "subnet": "172.20.0.0/16",
                                    "source_action_log_id": "dns-action"}],
    }
    mutate(snapshot)
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(snapshot))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener",
                        lambda *args: pytest.fail("network must not open for an invalid lab alias"))

    with pytest.raises(ScopeViolationError, match="outside targets.allowed"):
        http_request("http://172.20.0.2:3000/")


@pytest.mark.parametrize("location", ["http://127.0.0.1/admin", "https://admin.example.test/x",
                                       "https://outside.invalid/x", "javascript:alert(1)"])
def test_http_redirect_rejects_private_denied_and_out_of_scope_targets(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict, location: str
) -> None:
    redirect = HTTPError("https://api.example.test", 302, "Found", {"Location": location}, None)
    opener = SimpleNamespace(open=Mock(side_effect=redirect))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    with pytest.raises(ScopeViolationError):
        http_request("https://api.example.test")


def test_http_redirect_rejects_domain_resolving_to_private_address(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    redirect = HTTPError("https://api.example.test", 302, "Found", {"Location": "https://next.example.test/"}, None)
    opener = SimpleNamespace(open=Mock(side_effect=redirect))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    private_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 443))]
    monkeypatch.setattr("sandbox_env.tools_sdk.web.socket.getaddrinfo", Mock(return_value=private_dns))
    with pytest.raises(ScopeViolationError, match="private"):
        http_request("https://api.example.test")


def test_http_redirect_allows_only_validated_internal_lab_target_alias(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    http_scope["targets"] = {"allowed": [{"type": "domain", "value": "juice-shop"}], "denied": []}
    http_scope["sandbox_network"] = {
        "mode": "internal_lab", "deny_host_network": True, "lab_network_name": "artex-lab",
        "lab_target_services": ["juice-shop"],
    }
    http_scope["runtime_lab_subnets"] = ["172.20.0.0/16"]
    http_scope["runtime_lab_service_ips"] = [["juice-shop", "172.20.0.2"]]
    http_scope["runtime_target_aliases"] = [{
        "hostname": "juice-shop", "address": "172.20.0.2", "lab_service": "juice-shop",
        "network_name": "artex-lab", "subnet": "172.20.0.0/16", "source_action_log_id": "dns-action",
    }]
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    redirect = HTTPError("http://juice-shop:3000/", 302, "Found",
                         {"Location": "http://172.20.0.2:3000/rest/health"}, None)
    opener = SimpleNamespace(open=Mock(side_effect=[redirect, _response(200)]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))

    result = http_request("http://juice-shop:3000/")

    assert result["status"] == 200
    assert result["url"] == "http://172.20.0.2:3000/rest/health"
    assert opener.open.call_count == 2


def test_http_redirect_follows_each_in_scope_hop_and_changes_post_on_303(
    monkeypatch: pytest.MonkeyPatch, http_scope: dict
) -> None:
    first = HTTPError("https://api.example.test", 303, "See Other", {"Location": "https://next.example.test/result"}, None)
    final = _response(200)
    opener = SimpleNamespace(open=Mock(side_effect=[first, final]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    monkeypatch.setattr("sandbox_env.tools_sdk.web.socket.getaddrinfo", Mock(return_value=public_dns))
    result = http_request("https://api.example.test/create", method="POST", json_body={"x": 1})
    assert result["status"] == 200 and len(result["redirects"]) == 1
    second_request = opener.open.call_args_list[1].args[0]
    assert second_request.get_method() == "GET" and second_request.data is None
    assert result["url"] == "https://next.example.test/result"


def test_http_redirect_limit_and_policy_disable_are_enforced(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    redirect = HTTPError("https://api.example.test", 302, "Found", {"Location": "/next"}, None)
    opener = SimpleNamespace(open=Mock(side_effect=redirect))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    result = http_request("https://api.example.test", allow_redirects=False)
    assert result["status"] == 302 and opener.open.call_count == 1
    http_scope["http_policy"]["max_redirects"] = 0
    monkeypatch.setenv("ARTEX_SCOPE_SNAPSHOT", json.dumps(http_scope))
    result = http_request("https://api.example.test")
    assert result["status"] == 302 and opener.open.call_count == 2


def test_cross_origin_redirect_drops_auth_and_cookie_headers(monkeypatch: pytest.MonkeyPatch, http_scope: dict) -> None:
    redirect = HTTPError("https://api.example.test", 302, "Found", {"Location": "https://other.example.test/"}, None)
    final = _response(200)
    opener = SimpleNamespace(open=Mock(side_effect=[redirect, final]))
    monkeypatch.setattr("sandbox_env.tools_sdk.web.urllib.request.build_opener", Mock(return_value=opener))
    public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    monkeypatch.setattr("sandbox_env.tools_sdk.web.socket.getaddrinfo", Mock(return_value=public_dns))
    http_request("https://api.example.test", headers={"Authorization": "Bearer token"}, cookies={"sid": "secret"})
    next_headers = opener.open.call_args_list[1].args[0].headers
    assert not any(name.lower() in {"authorization", "cookie"} for name in next_headers)


def test_redirect_handler_does_not_follow_redirects() -> None:
    handler = HTTPRedirectHandler()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://other.test") is None
    from urllib.request import HTTPHandler, HTTPSHandler, HTTPRedirectHandler as DefaultRedirectHandler, build_opener
    opener = build_opener(handler, HTTPHandler(), HTTPSHandler())
    assert not any(type(installed) is DefaultRedirectHandler for installed in opener.handlers)
