"""Scope-aware HTTP request tools for authorized targets."""

import ipaddress
import fnmatch
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

from .utils import normalize_http_url

_SUPPORTED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_REDIRECT_CODES = {301, 302, 303, 307, 308}


class HTTPRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return redirect responses to the SDK for explicit per-hop validation."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        """Disable urllib's automatic redirects; ``http_request`` handles them."""
        return None


class ScopeViolationError(PermissionError):
    """Raised when a request or redirect violates the Intent scope snapshot."""


def _load_scope_snapshot() -> dict[str, Any]:
    """Load the read-only scope snapshot mounted by the sandbox manager."""
    snapshot_path = os.environ.get("ARTEX_SCOPE_SNAPSHOT_PATH")
    snapshot_json = os.environ.get("ARTEX_SCOPE_SNAPSHOT")
    try:
        if snapshot_path:
            snapshot = json.loads(Path(snapshot_path).read_text(encoding="utf-8"))
        elif snapshot_json:
            snapshot = json.loads(snapshot_json)
        else:
            raise ScopeViolationError("No Intent scope snapshot is available in the sandbox")
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeViolationError(f"Cannot read Intent scope snapshot: {exc}") from exc
    if not isinstance(snapshot, dict):
        raise ScopeViolationError("Intent scope snapshot must be a JSON object")
    policy, targets = snapshot.get("http_policy"), snapshot.get("targets")
    if not isinstance(policy, dict) or not isinstance(targets, dict):
        raise ScopeViolationError("Intent scope snapshot requires http_policy and targets")
    methods = policy.get("allowed_methods")
    if (not isinstance(methods, list) or not methods
            or any(not isinstance(method, str) or method.upper() not in _SUPPORTED_METHODS for method in methods)
            or not isinstance(policy.get("follow_redirects"), bool)
            or not isinstance(policy.get("max_redirects"), int)
            or isinstance(policy.get("max_redirects"), bool)
            or not 0 <= policy["max_redirects"] <= 10):
        raise ScopeViolationError("Intent scope snapshot contains an invalid http_policy")
    if (not isinstance(targets.get("allowed"), list) or not isinstance(targets.get("denied"), list)
            or not targets["allowed"]):
        raise ScopeViolationError("Intent scope snapshot contains an invalid target scope")
    return snapshot


def _host_allowed(host: str, target_rules: list[dict[str, Any]]) -> bool:
    """Match a hostname or IP against domain, IP and CIDR rules."""
    candidate = host.lower().rstrip(".")
    for rule in target_rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("value"), str):
            continue
        kind, value = rule.get("type"), rule["value"].lower().rstrip(".")
        if kind == "domain":
            if fnmatch.fnmatchcase(candidate, value):
                return True
        elif kind in {"ip", "cidr"}:
            try:
                address = ipaddress.ip_address(candidate)
                if kind == "ip" and address == ipaddress.ip_address(value):
                    return True
                if kind == "cidr" and address in ipaddress.ip_network(value, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _lab_subnets(snapshot: dict[str, Any]) -> list[Any]:
    """Return validated Docker lab subnets from trusted runtime context only."""
    sandbox = snapshot.get("sandbox_network")
    if not isinstance(sandbox, dict) or sandbox.get("mode") != "internal_lab" or sandbox.get("deny_host_network") is not True:
        return []
    values = snapshot.get("runtime_lab_subnets", [])
    if not isinstance(values, list):
        return []
    result = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            result.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return result


def _runtime_lab_alias(hostname: str, snapshot: dict[str, Any]) -> bool:
    """Check a runtime IP alias bound to an allowed hostname and internal subnet."""
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    sandbox = snapshot.get("sandbox_network", {})
    network_name = sandbox.get("lab_network_name") if isinstance(sandbox, dict) else None
    subnets = _lab_subnets(snapshot)
    if not network_name or not any(address in subnet for subnet in subnets):
        return False
    aliases = snapshot.get("runtime_target_aliases", [])
    if not isinstance(aliases, list):
        return False
    endpoint_ips = snapshot.get("runtime_lab_service_ips", [])
    if not isinstance(endpoint_ips, list):
        return False
    targets = snapshot["targets"]
    for alias in aliases:
        if not isinstance(alias, dict) or alias.get("network_name") != network_name:
            continue
        original = alias.get("hostname")
        service = alias.get("lab_service")
        if not isinstance(original, str) or not original:
            continue
        if (not isinstance(service, str) or original.casefold() != service.casefold()
                or service not in sandbox.get("lab_target_services", [])):
            continue
        if not any(isinstance(item, (list, tuple)) and len(item) == 2
                   and item[0] == service and str(item[1]) == str(address) for item in endpoint_ips):
            continue
        if _host_allowed(original, targets["denied"]) or not _host_allowed(original, targets["allowed"]):
            continue
        if str(alias.get("address", "")).strip() != str(address):
            continue
        if alias.get("source_action_log_id") and any(address in subnet for subnet in subnets):
            return True
    return False


def _validate_scoped_url(url: str, snapshot: dict[str, Any], *, redirect_hop: bool) -> str:
    """Validate a URL against denied-first target rules and redirect IP policy."""
    try:
        normalized = normalize_http_url(url)
    except ValueError as exc:
        raise ScopeViolationError(f"URL is not a valid scoped HTTP(S) target: {exc}") from exc
    hostname = urllib.parse.urlsplit(normalized).hostname
    if not hostname:
        raise ScopeViolationError("Request URL has no hostname")
    targets = snapshot["targets"]
    if _host_allowed(hostname, targets["denied"]):
        raise ScopeViolationError(f"Target {hostname!r} is explicitly denied by scope")
    hostname_allowed = _host_allowed(hostname, targets["allowed"])
    runtime_alias = _runtime_lab_alias(hostname, snapshot)
    if not hostname_allowed and not runtime_alias:
        raise ScopeViolationError(f"Target {hostname!r} is outside targets.allowed")
    if redirect_hop:
        if runtime_alias:
            addresses = [ipaddress.ip_address(hostname)]
        else:
            try:
                literal = ipaddress.ip_address(hostname)
                addresses = [literal]
            except ValueError:
                try:
                    records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
                    addresses = [ipaddress.ip_address(record[4][0].split("%", 1)[0]) for record in records]
                except (OSError, ValueError) as exc:
                    raise ScopeViolationError(f"Cannot verify redirect host address: {exc}") from exc
        subnets = _lab_subnets(snapshot)
        if not addresses or any(
            not address.is_global and not (
                (hostname_allowed or runtime_alias)
                and snapshot.get("sandbox_network", {}).get("mode") == "internal_lab"
                and any(address in subnet for subnet in subnets)
            )
            for address in addresses
        ):
            raise ScopeViolationError("Redirect to a private, loopback, link-local, or reserved IP outside the validated lab subnet is forbidden")
    return normalized


def _encode_request_body(
    data: str | bytes | dict[str, Any] | None,
    json_body: Any,
    headers: dict[str, str],
) -> bytes | None:
    """Encode mutually exclusive form/raw or JSON request data."""
    if data is not None and json_body is not None:
        raise ValueError("provide either data or json_body, not both")
    if json_body is not None:
        headers.setdefault("Content-Type", "application/json")
        return json.dumps(json_body, separators=(",", ":")).encode("utf-8")
    if isinstance(data, dict):
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return urllib.parse.urlencode(data, doseq=True).encode("utf-8")
    if isinstance(data, str):
        return data.encode("utf-8")
    return data


def _cookie_header(cookies: dict[str, str] | None) -> str | None:
    """Serialize a cookie mapping with standard cookie quoting rules."""
    if not cookies:
        return None
    jar = SimpleCookie()
    for name, value in cookies.items():
        jar[name] = value
    return "; ".join(morsel.OutputString().split(": ", 1)[-1] for morsel in jar.values())


def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | list[tuple[str, Any]] | None = None,
    data: str | bytes | dict[str, Any] | None = None,
    json_body: Any = None,
    cookies: dict[str, str] | None = None,
    allow_redirects: bool = True,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Send one scope-checked HTTP request and return a structured response.

    The enabled method set and redirect behavior are controlled by the
    sandbox-mounted Intent snapshot. Requests are not allowed unless the
    snapshot includes ``http_policy`` and ``targets.allowed``/``targets.denied``.
    Redirects are handled one hop at a time; every destination is checked
    denied-first against target scope, resolved, and rejected if it resolves to
    private, loopback, link-local, or reserved IP space. Cross-origin redirects
    do not receive caller authorization or cookies.

    Args:
        url: Absolute HTTP(S) URL for the initial authorized target.
        method: HTTP method. Supported values are GET, POST, PUT, DELETE,
            PATCH, HEAD, and OPTIONS, subject to ``http_policy.allowed_methods``.
        headers: Optional outgoing header mapping. Do not include credentials
            unless the authorized endpoint requires them.
        params: Optional query mapping or list of pairs, appended to the URL.
        data: Optional raw string/bytes or form mapping for the request body.
        json_body: Optional JSON-serializable body; mutually exclusive with data.
        cookies: Optional mapping serialized into a Cookie header.
        allow_redirects: Caller preference; redirects are followed only when
            this is true and scope ``http_policy.follow_redirects`` is true.
        timeout_seconds: Per-hop timeout from 0.1 to 60 seconds.

    Returns:
        Dictionary schema::

            {"url": str, "status": int | None, "reason": str | None,
             "method": str, "headers": {str: str}, "elapsed_ms": int,
             "redirects": [{"url": str, "status": int, "location": str}],
             "error": str | None}

        The response body is not read. HTTP error statuses are returned as
        ordinary status values; connection failures set ``status`` to None.
        Example: ``http_request("https://api.example.test/items", method="GET",
        params={"limit": 10})``.

    Raises:
        ScopeViolationError: If no valid Intent snapshot exists, the method or
            URL is out of scope, or any redirect hop violates scope.
        ValueError: If request parameters, method name, body, or timeout is invalid.

    Example:
        ``result = http_request("https://api.example.test/items", method="GET",
        headers={"Accept": "application/json"}, params={"limit": 10})``
    """
    snapshot = _load_scope_snapshot()
    normalized_method = method.upper()
    if normalized_method not in _SUPPORTED_METHODS:
        raise ValueError(f"Unsupported HTTP method: {method}")
    policy = snapshot["http_policy"]
    allowed_methods = {item.upper() for item in policy["allowed_methods"]}
    if normalized_method not in allowed_methods:
        raise ScopeViolationError(f"HTTP method {normalized_method} is not allowed by http_policy")
    if not isinstance(allow_redirects, bool):
        raise ValueError("allow_redirects must be boolean")
    if not 0.1 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be between 0.1 and 60")
    if params:
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query.extend(params.items() if isinstance(params, dict) else params)
        url = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query, doseq=True)))
    current_url = _validate_scoped_url(url, snapshot, redirect_hop=False)
    request_headers = {str(key): str(value) for key, value in (headers or {}).items()}
    cookie_value = _cookie_header(cookies)
    if cookie_value:
        request_headers.setdefault("Cookie", cookie_value)
    body = _encode_request_body(data, json_body, request_headers)
    current_method = normalized_method
    effective_redirects = allow_redirects and policy["follow_redirects"]
    max_redirects = policy["max_redirects"] if effective_redirects else 0
    redirects: list[dict[str, Any]] = []
    opener = urllib.request.build_opener(HTTPRedirectHandler(), urllib.request.HTTPHandler(),
                                         urllib.request.HTTPSHandler())
    started = time.monotonic()

    for redirect_count in range(max_redirects + 1):
        request = urllib.request.Request(current_url, data=body, headers=request_headers, method=current_method)
        try:
            response = opener.open(request, timeout=timeout_seconds)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"url": current_url, "status": None, "reason": None, "method": current_method,
                    "headers": {}, "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "redirects": redirects, "error": f"{type(exc).__name__}: {exc}"}
        try:
            status = int(response.status if hasattr(response, "status") else response.code)
            response_headers = {str(name): str(value) for name, value in response.headers.items()}
            reason = str(getattr(response, "reason", "")) or None
            location = response.headers.get("Location")
            if status not in _REDIRECT_CODES or not location or not effective_redirects:
                return {"url": current_url, "status": status, "reason": reason,
                        "method": current_method, "headers": response_headers,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "redirects": redirects, "error": None}
            if redirect_count >= max_redirects:
                return {"url": current_url, "status": status, "reason": reason,
                        "method": current_method, "headers": response_headers,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "redirects": redirects, "error": "maximum redirect count reached"}
            next_url = urllib.parse.urljoin(current_url, location)
            next_url = _validate_scoped_url(next_url, snapshot, redirect_hop=True)
            redirects.append({"url": current_url, "status": status, "location": next_url})
            old_parts, new_parts = urllib.parse.urlsplit(current_url), urllib.parse.urlsplit(next_url)
            old_origin = (old_parts.scheme, old_parts.hostname, old_parts.port)
            new_origin = (new_parts.scheme, new_parts.hostname, new_parts.port)
            if old_origin != new_origin:
                request_headers = {key: value for key, value in request_headers.items()
                                   if key.lower() not in {"authorization", "proxy-authorization", "cookie"}}
            if status == 303 or (status in {301, 302} and current_method == "POST"):
                current_method, body = "GET", None
            if current_method not in allowed_methods:
                raise ScopeViolationError(f"Redirect changes method to disallowed {current_method}")
            current_url = next_url
        finally:
            response.close()
    raise AssertionError("HTTP redirect loop exited unexpectedly")


def http_probe(url: str, method: str = "HEAD", timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Compatibility wrapper around ``http_request`` for status/header probes.

    Args:
        url: Absolute URL on an authorized target.
        method: HEAD by default; may be GET if the scope policy permits it.
        timeout_seconds: Per-hop timeout from 0.1 to 60 seconds.

    Returns:
        The same structured result schema as ``http_request``. The body is
        never read. Example: ``http_probe("https://api.example.test/health")``.

    Raises:
        ScopeViolationError: If the scope snapshot, target, method, or redirect
            is not allowed.
        ValueError: If URL or timeout is invalid.

    Example:
        ``probe = http_probe("https://api.example.test/health", method="HEAD")``
    """
    return http_request(url, method=method, timeout_seconds=timeout_seconds)


def fetch_headers(url: str, timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Compatibility helper returning a compact HEAD response header record.

    Args:
        url: Absolute HTTP(S) URL on an authorized target.
        timeout_seconds: Per-hop timeout from 0.1 to 60 seconds.

    Returns:
        Dict schema:: ``{"url": str, "status": int | None,
        "headers": {str: str}, "elapsed_ms": int, "error": str | None}``.
        Example: ``fetch_headers("https://api.example.test/robots.txt")``.

    Raises:
        ScopeViolationError: If scope, target, method, or redirect is invalid.
        ValueError: If URL or timeout is invalid.

    Example:
        ``headers = fetch_headers("https://api.example.test/robots.txt")``
    """
    result = http_request(url, method="HEAD", timeout_seconds=timeout_seconds)
    return {"url": result["url"], "status": result["status"], "headers": result["headers"],
            "elapsed_ms": result["elapsed_ms"], "error": result["error"]}
