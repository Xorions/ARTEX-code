"""Session-level exploration state used to skip redundant work at the logic level.

This module tracks what has already been probed, scanned, and executed during a
single assessment run so the Planner can avoid generating duplicate Intents and
the Orchestrator can detect vector exhaustion before the Worker ever attempts a
duplicate-script skip.

It is intentionally independent of the durable `ExplorationGraph` / SQLite schema:
it is a lightweight in-memory session object shared by the Planner and the
orchestrator loop for one run.
"""

from __future__ import annotations

import difflib
import re
from typing import Any
from urllib.parse import urlparse

from src.agents.state import Intent
from src.memory.asset_graph import AssetGraph

#: All recognized assessment vectors, in priority order.
VECTORS: tuple[str, ...] = ("port_scan", "dir_enum", "header_check", "endpoint_probe")

#: Similarity threshold above which a new Intent is considered a duplicate of an
#: already-succeeded or duplicate-skipped Intent.
SIMILARITY_THRESHOLD = 0.75

#: Consecutive duplicate-script skips per (target, vector) before exhaustion.
EXHAUSTION_SKIP_LIMIT = 2

_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_PATH_RE = re.compile(
    r"(?<![\w.:/])/[A-Za-z0-9._~%!$&'()*+,;=:@-]+(?:/[A-Za-z0-9._~%!$&'()*+,;=:@-]*)*"
    r"(?:\?[A-Za-z0-9._~%!$&'()*+,;=:@/?-]*)?"
)
_ROOT_RE = re.compile(r"(?<![\w.:/])/(?![\w/])")
_HOST_PORT_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+:(\d{2,5})(?=/|\b)")
_PORT_HINT_RE = re.compile(r"\bport\s*(?:number\s*)?[:#]?\s*(\d{1,5})\b", re.IGNORECASE)
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b")
_TOOL_RE = re.compile(
    r"\b(artex_sdk\.[a-z_]+|check_security_headers|extract_json_keys|status_code_summary|"
    r"batch_probe|regex_match|build_url|fetch_headers|http_probe|http_request|dns_lookup|port_scan)\b",
    re.IGNORECASE,
)


def _normalize_text(text: str) -> str:
    """Lowercase and collapse whitespace for comparison."""
    return re.sub(r"\s+", " ", (text or "").strip().casefold())


def _similarity(a: str, b: str) -> float:
    """Return difflib SequenceMatcher similarity ratio between two strings."""
    return difflib.SequenceMatcher(None, a, b).ratio()


def _normalize_endpoint_path(path: str) -> str:
    """Normalize an endpoint path: collapse slashes, drop trailing slash, casefold."""
    normalized = re.sub(r"/{2,}", "/", path.strip())
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    normalized = normalized.rstrip("/") or "/"
    return normalized.casefold()


def _valid_port(value: Any) -> int | None:
    """Return a valid TCP port or None for non-port values such as status codes."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        return None
    return value


def _extract_endpoint_details(objective: str) -> tuple[str | None, str | None, str | None, int | None]:
    """Extract (method, tool, path, port) hints from a free-text objective.

    Only explicit URL paths, relative endpoint paths, explicit host/URL ports,
    and ``port N`` hints are recognized. Bare integers such as HTTP status codes
    (200/401/403/500) are never treated as ports.
    """
    text = objective or ""
    path: str | None = None
    port: int | None = None
    working = text

    url_match = _HTTP_URL_RE.search(text)
    if url_match:
        raw_url = url_match.group(0).rstrip(".,;:)")
        working = text[:url_match.start()] + " " + text[url_match.end():]
        try:
            parsed = urlparse(raw_url)
            port = _valid_port(parsed.port)
            raw_path = parsed.path or "/"
            if parsed.query:
                raw_path = f"{raw_path}?{parsed.query}"
            path = _normalize_endpoint_path(raw_path)
        except ValueError:
            path = None

    if port is None:
        host_port = _HOST_PORT_RE.search(working)
        if host_port:
            port = _valid_port(int(host_port.group(1)))
            working = working[:host_port.start()] + " " + working[host_port.end():]

    if port is None:
        hint = _PORT_HINT_RE.search(working)
        if hint:
            port = _valid_port(int(hint.group(1)))

    if path is None:
        for candidate in _PATH_RE.finditer(working):
            raw_path = candidate.group(0).rstrip(".,;:)")
            if raw_path:
                path = _normalize_endpoint_path(raw_path)
                break
        else:
            if _ROOT_RE.search(working):
                path = "/"

    method_match = _METHOD_RE.search(text)
    method = method_match.group(1) if method_match else None
    tool_match = _TOOL_RE.search(text)
    tool = tool_match.group(1).rsplit(".", 1)[-1].casefold() if tool_match else None
    return method, tool, path, port


def _url_port(url: str) -> int | None:
    """Best-effort extraction of an explicit TCP port from a URL."""
    try:
        return urlparse(url).port
    except ValueError:
        return None


def _structured_output(output: Any) -> dict[str, Any] | list[Any] | None:
    """Parse a sandbox stdout payload into a dict or list when possible."""
    if not isinstance(output, str) or not output.strip():
        return None
    try:
        import json
        result = json.loads(output)
    except json.JSONDecodeError:
        try:
            import ast
            result = ast.literal_eval(output)
        except (SyntaxError, ValueError):
            return None
    return result if isinstance(result, (dict, list)) else None


class AlreadyExplored:
    """Track what has already been explored in a session.

    Attributes:
        probed_endpoints: set of (method, url_or_path, port) from successful
            HTTP actions.
        scanned_ports: set of (host, port) from successful port scans.
        executed_capabilities: target_asset_id -> {tool_name: count}.
        intent_history: list of recorded Intent outcomes (fingerprint, target,
            normalized objective, status).
        vector_skip_counts: (target_asset_id, vector) -> consecutive duplicate
            skip count.
        exhausted_vectors: set of (target_asset_id, vector) that are exhausted.
    """

    def __init__(self) -> None:
        self.probed_endpoints: set[tuple[str, str, int | None]] = set()
        self.scanned_ports: set[tuple[str, int]] = set()
        self.executed_capabilities: dict[str, dict[str, int]] = {}
        self.intent_history: list[dict[str, Any]] = []
        self.vector_skip_counts: dict[tuple[str, str], int] = {}
        self.exhausted_vectors: set[tuple[str, str]] = set()
        self.similarity_threshold = SIMILARITY_THRESHOLD

    # ------------------------------------------------------------------ #
    # Fingerprinting / pre-flight deduplication
    # ------------------------------------------------------------------ #
    def _target_of(self, intent: Intent, asset_graph: AssetGraph) -> str:
        node = asset_graph.get_node(intent.target_asset_id) or {}
        return str(node.get("value", "")).lower().rstrip(".")

    def fingerprint(self, intent: Intent, asset_graph: AssetGraph) -> tuple[str, str, str | None, str | None, str | None, int | None]:
        """Return the normalized (target, action, tool, method, path, port) fingerprint."""
        target = self._target_of(intent, asset_graph)
        method, tool, path, port = _extract_endpoint_details(intent.objective)
        return (target, intent.type.value, tool, method, path, port)

    @staticmethod
    def _same_action_and_endpoint(
        fingerprint: tuple[Any, ...], existing: tuple[Any, ...] | None,
    ) -> bool:
        """Return True when action, tool, method, path, and port all match."""
        if not isinstance(existing, tuple) or len(existing) != len(fingerprint):
            return False
        return fingerprint[1:] == existing[1:]

    def is_duplicate_intent(self, intent: Intent, asset_graph: AssetGraph) -> bool:
        """Return True when the Intent duplicates already-explored work.

        An Intent is only a duplicate when it targets the same asset and uses the
        same action, tool, HTTP method, endpoint path, and port as a succeeded or
        skipped Intent. Follow-up Intents on the same host but with a different
        endpoint or method are never dropped.

        For an Intent with an explicit endpoint fingerprint, an exact fingerprint
        match is dropped immediately. For pathless Intents (or when checking
        wording variants), the normalized objective must reach
        ``similarity_threshold``.
        """
        fp = self.fingerprint(intent, asset_graph)
        normalized_objective = _normalize_text(intent.objective)
        has_explicit_endpoint = any(value is not None for value in fp[2:])
        for entry in self.intent_history:
            if entry.get("status") not in {"done", "skipped"}:
                continue
            existing = entry.get("fingerprint")
            if has_explicit_endpoint and existing == fp:
                return True
            if entry.get("target_asset_id") != intent.target_asset_id:
                continue
            if not self._same_action_and_endpoint(fp, existing):
                continue
            if _similarity(normalized_objective, entry.get("normalized_objective", "")) >= self.similarity_threshold:
                return True
        return False

    def record_intent(self, intent: Intent, asset_graph: AssetGraph, status: str = "pending") -> None:
        """Record an Intent outcome into the fingerprint history."""
        target = self._target_of(intent, asset_graph)
        self.intent_history.append({
            "intent_id": intent.id,
            "target_asset_id": intent.target_asset_id,
            "target": target,
            "type": intent.type.value,
            "objective": intent.objective,
            "normalized_objective": _normalize_text(intent.objective),
            "fingerprint": self.fingerprint(intent, asset_graph),
            "status": status,
        })

    # ------------------------------------------------------------------ #
    # Recording successful actions (state tracking)
    # ------------------------------------------------------------------ #
    def record_successful_action(self, action_log: Any, intent: Intent,
                                 asset_graph: AssetGraph) -> None:
        """Update probed_endpoints, scanned_ports and executed_capabilities."""
        tools_used = getattr(action_log, "tools_used", None)
        stdout = getattr(action_log, "stdout_truncated", None)
        if tools_used is None:
            tools_used = action_log.get("tools_used", []) if isinstance(action_log, dict) else []
        if stdout is None:
            stdout = action_log.get("stdout_truncated", "") if isinstance(action_log, dict) else ""
        target_asset_id = intent.target_asset_id
        node = asset_graph.get_node(target_asset_id) or {}
        host = str(node.get("value", "")).lower().rstrip(".")
        tools = set(tools_used or [])

        capabilities = self.executed_capabilities.setdefault(target_asset_id, {})
        for tool in tools:
            capabilities[tool] = capabilities.get(tool, 0) + 1

        output = _structured_output(stdout)
        if output is None:
            return

        def add_probed(item: dict[str, Any]) -> None:
            item_status = item.get("status")
            if isinstance(item_status, bool) or not isinstance(item_status, int) \
                    or not 100 <= item_status <= 599:
                return
            item_method = str(item.get("method", "GET")).upper()
            item_url = item.get("url")
            item_path = item.get("path")
            if isinstance(item_url, str) and item_url:
                self.probed_endpoints.add((item_method, item_url, _url_port(item_url)))
            elif isinstance(item_path, str) and item_path:
                self.probed_endpoints.add((item_method, item_path, None))

        # port_scan output -> scanned_ports
        if isinstance(output, dict) and "recon.port_scan" in tools \
                and isinstance(output.get("status"), str) and output.get("status") == "ok":
            scan_host = str(output.get("host", host or "")).lower().rstrip(".")
            for port_row in output.get("ports", []) or []:
                if not isinstance(port_row, dict):
                    continue
                port = port_row.get("port")
                port_state = str(port_row.get("state", "")).casefold()
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    continue
                if port_state == "open":
                    self.scanned_ports.add((scan_host, port))

        # HTTP output -> probed_endpoints (dict results or list-shaped batch_probe output)
        http_tools = {"web.http_request", "web.http_probe", "web.fetch_headers"} & tools
        artex_http = {"artex_sdk.get", "artex_sdk.post", "artex_sdk.head", "artex_sdk.batch_probe"} & tools
        if http_tools or artex_http:
            if isinstance(output, dict):
                add_probed(output)
                for key in ("results", "probes", "endpoints"):
                    nested = output.get(key)
                    if isinstance(nested, list):
                        for item in nested:
                            if isinstance(item, dict):
                                add_probed(item)
            elif isinstance(output, list):
                for item in output:
                    if isinstance(item, dict):
                        add_probed(item)

    # ------------------------------------------------------------------ #
    # Vector exhaustion
    # ------------------------------------------------------------------ #
    @classmethod
    def categorize_vector(cls, intent: Intent) -> str:
        """Categorize an Intent into one of the assessment vectors."""
        objective = _normalize_text(intent.objective)
        intent_type = intent.type.value
        if intent_type == "scan" or "port" in objective or "nmap" in objective:
            return "port_scan"
        if intent_type in {"enum", "fuzz"} or any(token in objective for token in ("dir", "endpoint", "path", "enum")):
            return "dir_enum"
        if intent_type == "verify" or "header" in objective:
            return "header_check"
        return "endpoint_probe"

    def is_vector_exhausted(self, target_asset_id: str, vector: str) -> bool:
        """Return True when a vector is exhausted for a target."""
        return (target_asset_id, vector) in self.exhausted_vectors

    def note_vector_skip(self, target_asset_id: str, vector: str) -> bool:
        """Record a duplicate-script skip for a vector.

        Returns True when the vector becomes exhausted as a result of this call.
        """
        key = (target_asset_id, vector)
        self.vector_skip_counts[key] = self.vector_skip_counts.get(key, 0) + 1
        if self.vector_skip_counts[key] >= EXHAUSTION_SKIP_LIMIT:
            self.exhausted_vectors.add(key)
            return True
        return False

    def note_vector_progress(self, target_asset_id: str, vector: str) -> None:
        """Reset the consecutive duplicate-skip streak for a vector on progress.

        An exhausted vector stays exhausted for the session; only the streak of
        consecutive duplicate-script skips is cleared.
        """
        self.vector_skip_counts.pop((target_asset_id, vector), None)

    def remaining_vectors(self, target_asset_id: str) -> list[str]:
        """Return vectors not yet exhausted for a target, in priority order."""
        return [vector for vector in VECTORS
                if (target_asset_id, vector) not in self.exhausted_vectors]

    def all_vectors_exhausted(self, target_asset_ids: list[str]) -> bool:
        """Return True when every target has no remaining vectors."""
        if not target_asset_ids:
            return False
        return all(not self.remaining_vectors(target_id) for target_id in target_asset_ids)

    # ------------------------------------------------------------------ #
    # Compact context summary for the Planner
    # ------------------------------------------------------------------ #
    def compact_summary(self, target_asset_id: str, asset_graph: AssetGraph,
                        storage: Any) -> dict[str, Any]:
        """Build a compact JSON summary replacing raw log dumps in Planner context."""
        node = asset_graph.get_node(target_asset_id) or {}
        target = str(node.get("value", ""))
        host = target.lower().rstrip(".")
        open_ports = sorted({port for (h, port) in self.scanned_ports if h == host})
        probed_paths = sorted({
            url_or_path for (method, url_or_path, port) in self.probed_endpoints
            if url_or_path and (url_or_path.startswith("/") or host in url_or_path.lower())
        })
        findings = [{
            "finding_type": f.get("finding_type"),
            "severity": f.get("severity"),
        } for f in storage.list_findings(target_asset_id)]
        return {
            "target": target,
            "open_ports": open_ports,
            "probed_paths": probed_paths,
            "exhausted_vectors": sorted({v for (t, v) in self.exhausted_vectors if t == target_asset_id}),
            "remaining_vectors": self.remaining_vectors(target_asset_id),
            "findings_so_far": findings,
        }
