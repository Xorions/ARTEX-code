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
__all__ = ["build_url", "get", "post", "head", "batch_probe", "extract_json_keys",
           "status_code_summary", "check_security_headers", "regex_match"]


def build_url(path: str, base_url: str | None = None) -> str:
    """Build a scoped URL from a path using the confirmed active HTTP base.

    Args:
        path: Relative endpoint path, such as ``/rest/products/search``.
        base_url: Optional absolute base URL. If omitted, the first currently
            confirmed ``known_http_endpoints`` entry is selected. When none is
            available, the first concrete hostname/IP in ``targets.allowed``
            is used with HTTP's default port.

    Returns:
        An absolute HTTP(S) URL validated against the current scope snapshot.

    Example:
        ``url = build_url("/rest/products/search")`` may return
        ``"http://juice-shop:3000/rest/products/search"`` when that base was
        confirmed by an earlier in-scope HTTP probe.
    """
    if not isinstance(path, str) or not path or len(path) > 2_048:
        raise ValueError("path must be a non-empty string no longer than 2048 characters")
    path_parts = urllib.parse.urlsplit(path)
    if path.startswith("//") or path_parts.scheme or path_parts.netloc:
        raise ValueError("path must be relative and may not replace the scoped host")
    snapshot = _load_scope_snapshot()
    candidates = [base_url] if base_url is not None else snapshot.get("known_http_endpoints", [])
    if not isinstance(candidates, list):
        candidates = []
    selected: str | None = None
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        try:
            selected = _validate_scoped_url(candidate, snapshot, redirect_hop=False)
            break
        except ScopeViolationError:
            continue
    if selected is None and base_url is None:
        for rule in snapshot["targets"]["allowed"]:
            if not isinstance(rule, dict) or rule.get("type") not in {"domain", "ip"}:
                continue
            hostname = rule.get("value")
            if not isinstance(hostname, str) or "*" in hostname:
                continue
            candidate = f"http://{hostname.rstrip('.')}"
            try:
                selected = _validate_scoped_url(candidate, snapshot, redirect_hop=False)
                break
            except ScopeViolationError:
                continue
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
    """Count response statuses and transport errors from HTTP result mappings.

    Args:
        results: Sequence of mappings returned by ``get``, ``post``, ``head``,
            or ``batch_probe``.

    Returns:
        ``{"total": int, "reachable": int, "errors": int,
        "by_status": {status_string: count}}``. Reachable means an integer
        HTTP status was received, including 4xx/5xx responses.

    Example:
        ``status_code_summary(batch_probe(["/", "/health"]))``
    """
    statuses = Counter(str(result["status"]) for result in results
                       if isinstance(result, Mapping) and isinstance(result.get("status"), int)
                       and not isinstance(result.get("status"), bool))
    total = len(results)
    reachable = sum(statuses.values())
    return {"total": total, "reachable": reachable, "errors": total - reachable,
            "by_status": dict(sorted(statuses.items()))}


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
