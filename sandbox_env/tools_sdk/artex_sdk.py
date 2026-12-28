"""Compact, scope-aware helpers for common worker HTTP and parsing tasks."""

import json
import re
import urllib.parse
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .web import ScopeViolationError, _load_scope_snapshot, _validate_scoped_url, http_request

_MAX_BATCH_PATHS = 20
_MAX_REGEX_TEXT = 20_000
_MAX_REGEX_MATCHES = 100
_HTTP_LIKELY_PORTS = (80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000)
_HTTPS_PORTS = {443, 8443}
__all__ = ["build_url", "get", "post", "head", "batch_probe", "extract_json_keys",
           "status_code_summary", "check_security_headers", "regex_match"]


def _first_valid_base(candidates: Sequence[Any], snapshot: Mapping[str, Any]) -> str | None:
    """Return the first candidate origin URL accepted by the scope snapshot."""
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        try:
            return _validate_scoped_url(candidate, snapshot, redirect_hop=False)
        except ScopeViolationError:
            continue
    return None


def _origins_for_open_ports(hostname: str, ports: Sequence[int]) -> list[str]:
    """Build candidate HTTP origins for open TCP ports, preferring common HTTP ports."""
    host = hostname.rstrip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    ordered = [port for port in ports if port in _HTTP_LIKELY_PORTS]
    ordered.extend(port for port in ports if port not in _HTTP_LIKELY_PORTS)
    origins: list[str] = []
    for port in ordered:
        scheme = "https" if port in _HTTPS_PORTS else "http"
        origin = f"{scheme}://{host}" if port in {80, 443} else f"{scheme}://{host}:{port}"
        if origin not in origins:
            origins.append(origin)
    return origins


def build_url(path: str, base_url: str | None = None) -> str:
    """Build a scoped URL from a path using the confirmed active HTTP base.

    Args:
        path: Relative endpoint path, such as ``/rest/products/search``.
        base_url: Optional absolute base URL. If omitted, the first currently
            confirmed ``known_http_endpoints`` entry is selected. When none is
            available, open TCP ports recorded in ``known_open_ports`` (from
            ``recon.port_scan``) are tried against the allowed hostname/IP,
            preferring common HTTP ports. If no open port is known either, the
            first concrete hostname/IP in ``targets.allowed`` is used with
            HTTP's default port.

    Returns:
        An absolute HTTP(S) URL validated against the current scope snapshot.

    Example:
        ``url = build_url("/rest/products/search")`` may return
        ``"http://juice-shop:3000/rest/products/search"`` when that base was
        confirmed by an earlier in-scope HTTP probe or when port 3000 was
        recorded as open by ``recon.port_scan``.
    """
    if not isinstance(path, str) or not path or len(path) > 2_048:
        raise ValueError("path must be a non-empty string no longer than 2048 characters")
    path_parts = urllib.parse.urlsplit(path)
    if path.startswith("//") or path_parts.scheme or path_parts.netloc:
        raise ValueError("path must be relative and may not replace the scoped host")
    snapshot = _load_scope_snapshot()
    if base_url is not None:
        base_candidates: list[Any] = [base_url]
    else:
        endpoints = snapshot.get("known_http_endpoints", [])
        base_candidates = list(endpoints) if isinstance(endpoints, list) else []
    selected = _first_valid_base(base_candidates, snapshot)
    if selected is None and base_url is None:
        raw_ports = snapshot.get("known_open_ports", [])
        open_ports: list[int] = []
        if isinstance(raw_ports, list):
            for port in raw_ports:
                if (isinstance(port, int) and not isinstance(port, bool)
                        and 1 <= port <= 65535 and port not in open_ports):
                    open_ports.append(port)
        allowed_hosts: list[str] = []
        for rule in snapshot["targets"]["allowed"]:
            if not isinstance(rule, dict) or rule.get("type") not in {"domain", "ip"}:
                continue
            hostname = rule.get("value")
            if not isinstance(hostname, str) or not hostname.strip() or "*" in hostname:
                continue
            allowed_hosts.append(hostname.strip().rstrip("."))
        if open_ports:
            for hostname in allowed_hosts:
                selected = _first_valid_base(_origins_for_open_ports(hostname, open_ports), snapshot)
                if selected is not None:
                    break
        if selected is None:
            for hostname in allowed_hosts:
                selected = _first_valid_base([f"http://{hostname}"], snapshot)
                if selected is not None:
                    break
    if selected is None:
        raise ScopeViolationError("No in-scope HTTP base URL is available for this path")
    result = urllib.parse.urljoin(selected.rstrip("/") + "/", path.lstrip("/"))
    return _validate_scoped_url(result, snapshot, redirect_hop=False)


def get(url: str, *, headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None, timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Send a scope-checked GET request and return the structured HTTP result.

    Args:
        url: Absolute in-scope URL, or a relative path resolved by ``build_url``.
        headers: Optional HTTP request headers.
        params: Optional query parameter mapping.
        timeout_seconds: Per-hop timeout from 0.1 through 60 seconds.

    Returns:
        The ``http_request`` result mapping with URL, status, headers, redirects,
        elapsed time, and error fields.

    Example:
        ``result = get(build_url("/rest/products/search", "http://juice-shop:3000"))``
    """
    target = build_url(url) if _is_relative_path(url) else url
    return http_request(target, method="GET", headers=headers, params=params,
                        timeout_seconds=timeout_seconds)


def post(url: str, *, headers: Mapping[str, str] | None = None,
         data: str | bytes | None = None, json_body: Any = None,
         params: Mapping[str, Any] | None = None, timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Send a scope-checked POST request with optional form or JSON body.

    Args:
        url: Absolute in-scope URL, or a relative path resolved by ``build_url``.
        headers: Optional HTTP request headers.
        data: Optional raw/form body accepted by ``http_request``.
        json_body: Optional JSON-serializable request body.
        params: Optional query parameter mapping.
        timeout_seconds: Per-hop timeout from 0.1 through 60 seconds.

    Returns:
        The structured ``http_request`` result mapping. The active HTTP policy
        is checked for POST before opening the network connection.

    Example:
        ``result = post("/api/search", json_body={"q": "widget"})``
    """
    target = build_url(url) if _is_relative_path(url) else url
    return http_request(target, method="POST", headers=headers, params=params, data=data,
                        json_body=json_body, timeout_seconds=timeout_seconds)


def head(url: str, *, headers: Mapping[str, str] | None = None,
         timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Send a scope-checked HEAD request without reading a response body.

    Args:
        url: Absolute in-scope URL, or a relative path resolved by ``build_url``.
        headers: Optional HTTP request headers.
        timeout_seconds: Per-hop timeout from 0.1 through 60 seconds.

    Returns:
        The structured ``http_request`` result mapping, including status and headers.

    Example:
        ``result = head("/robots.txt")``
    """
    target = build_url(url) if _is_relative_path(url) else url
    return http_request(target, method="HEAD", headers=headers, timeout_seconds=timeout_seconds)


def batch_probe(paths: Sequence[str], *, base_url: str | None = None, method: str = "GET",
                headers: Mapping[str, str] | None = None,
                timeout_seconds: float = 10.0) -> list[dict[str, Any]]:
    """Probe up to 20 relative paths sequentially in one worker execution.

    Each URL is built from the supplied or confirmed active base and passed to
    ``http_request`` separately, so scope, HTTP method, and redirect policy are
    rechecked for every path. A path can never change the base host.

    Args:
        paths: Relative endpoint paths. A maximum of 20 paths is accepted.
        base_url: Optional absolute base URL validated against Intent scope.
        method: HTTP method. The live ``http_policy.allowed_methods`` is enforced.
        headers: Optional headers applied to every request.
        timeout_seconds: Per-hop timeout from 0.1 through 60 seconds.

    Returns:
        A list of mappings, each containing the original path and structured
        HTTP result fields. Scope violations raise ``ScopeViolationError``.

    Example:
        ``results = batch_probe(["/", "/robots.txt"], base_url="http://juice-shop:3000")``
    """
    if not isinstance(paths, Sequence) or isinstance(paths, (str, bytes)):
        raise ValueError("paths must be a sequence of relative paths")
    if len(paths) > _MAX_BATCH_PATHS:
        raise ValueError(f"batch_probe accepts at most {_MAX_BATCH_PATHS} paths")
    results: list[dict[str, Any]] = []
    for path in paths:
        url = build_url(path, base_url=base_url)
        result = http_request(url, method=method, headers=headers, timeout_seconds=timeout_seconds)
        results.append({"path": path, **result})
    return results


def extract_json_keys(payload: str | Mapping[str, Any], keys: Sequence[str]) -> dict[str, Any]:
    """Extract selected top-level keys from a JSON object or mapping.

    Args:
        payload: JSON text or mapping to inspect. Nested input is not executed.
        keys: Up to 100 top-level key names to retain.

    Returns:
        A mapping containing only requested keys present in the parsed object.

    Example:
        ``extract_json_keys('{"id":7,"name":"item"}', ["id"])`` returns
        ``{"id": 7}``.
    """
    if not isinstance(keys, Sequence) or isinstance(keys, (str, bytes)) or len(keys) > 100:
        raise ValueError("keys must be a sequence containing at most 100 names")
    parsed: Any = json.loads(payload) if isinstance(payload, str) else payload
    if not isinstance(parsed, Mapping):
        raise ValueError("payload must contain a JSON object")
    return {key: parsed[key] for key in keys if isinstance(key, str) and key in parsed}


def status_code_summary(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Count response statuses and list transport failures from HTTP result mappings.

    Args:
        results: Sequence of mappings returned by ``get``, ``post``, ``head``,
            or ``batch_probe``.

    Returns:
        ``{"total": int, "reachable": int, "errors": int,
        "by_status": {status_string: count}}``. Reachable means an integer
        HTTP status was received, including 4xx/5xx responses. When ``errors``
        is greater than zero, the mapping also contains ``"failures"``: a list
        with each attempted ``url``, the ``error`` detail, and ``path`` or
        ``method`` when available, so failed probes can be debugged.

    Example:
        ``status_code_summary(batch_probe(["/", "/health"]))``
    """
    statuses: Counter[str] = Counter()
    failures: list[dict[str, Any]] = []
    total = len(results)
    for result in results:
        if not isinstance(result, Mapping):
            failures.append({"error": "result is not a mapping"})
            continue
        status = result.get("status")
        if isinstance(status, int) and not isinstance(status, bool):
            statuses[str(status)] += 1
            continue
        failure: dict[str, Any] = {}
        for key in ("method", "path", "url"):
            value = result.get(key)
            if isinstance(value, str) and value:
                failure[key] = value
        error = result.get("error")
        failure["error"] = str(error)[:500] if error else "no HTTP status received"
        failures.append(failure)
    reachable = sum(statuses.values())
    summary: dict[str, Any] = {"total": total, "reachable": reachable,
                               "errors": total - reachable,
                               "by_status": dict(sorted(statuses.items()))}
    if failures:
        summary["failures"] = failures
    return summary


def check_security_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    """Summarize presence of common browser security response headers.

    Args:
        headers: Response header mapping returned by an HTTP helper.

    Returns:
        ``{"present": [header_names], "missing": [header_names]}`` for
        HSTS, CSP, content-type options, frame options, referrer policy, and
        permissions policy. Values are omitted from the summary.

    Example:
        ``check_security_headers(result["headers"])``
    """
    required = ("strict-transport-security", "content-security-policy",
                "x-content-type-options", "x-frame-options", "referrer-policy",
                "permissions-policy")
    available = {str(name).casefold().strip() for name in headers}
    present = [name for name in required if name in available]
    missing = [name for name in required if name not in available]
    return {"present": present, "missing": missing}


def regex_match(text: str, pattern: str, *, max_matches: int = 50) -> list[str]:
    """Return bounded regular-expression matches from response text.

    Args:
        text: Text to search, limited to its first 20,000 characters.
        pattern: Python regular expression, limited to 512 characters.
        max_matches: Maximum result count from 1 through 100.

    Returns:
        A list of matched strings, truncated to ``max_matches``.

    Example:
        ``regex_match("status=200", r"status=(\\d+)")`` returns ``["status=200"]``.
    """
    if not isinstance(text, str) or not isinstance(pattern, str) or len(pattern) > 512:
        raise ValueError("text and a pattern no longer than 512 characters are required")
    if not 1 <= max_matches <= _MAX_REGEX_MATCHES:
        raise ValueError(f"max_matches must be between 1 and {_MAX_REGEX_MATCHES}")
    return [match.group(0) for match in re.finditer(pattern, text[:_MAX_REGEX_TEXT])][:max_matches]


def _is_relative_path(value: str) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urllib.parse.urlsplit(value)
    return not parsed.scheme and not parsed.netloc
