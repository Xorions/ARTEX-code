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

_URL_RE = re.compile(r"https?://[^/\s]+(?::(\d+))?(/[^\s]*)?")
_PORT_RE = re.compile(r"\b(\d{2,5})\b")


def _normalize_text(text: str) -> str:
    """Lowercase and collapse whitespace for comparison."""
    return re.sub(r"\s+", " ", (text or "").strip().casefold())


def _similarity(a: str, b: str) -> float:
    """Return difflib SequenceMatcher similarity ratio between two strings."""
    return difflib.SequenceMatcher(None, a, b).ratio()


def _extract_path_port(objective: str) -> tuple[str | None, int | None]:
    """Best-effort extraction of a path and port from a free-text objective."""
    path: str | None = None
    port: int | None = None
    match = _URL_RE.search(objective or "")
    if match:
        if match.group(1):
            port = int(match.group(1))
        path = match.group(2) or "/"
    else:
        port_match = _PORT_RE.search(objective or "")
        if port_match:
            port = int(port_match.group(1))
    return path, port


def _url_port(url: str) -> int | None:
    """Best-effort extraction of an explicit TCP port from a URL."""
    try:
        return urlparse(url).port
    except ValueError:
        return None


def _structured_output(output: Any) -> dict[str, Any] | None:
    """Parse a sandbox stdout payload into a dict when possible."""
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
    return result if isinstance(result, dict) else None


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

    def fingerprint(self, intent: Intent, asset_graph: AssetGraph) -> tuple[str, str, str | None, int | None]:
        """Return the normalized (target, action, path, port) fingerprint."""
        target = self._target_of(intent, asset_graph)
        path, port = _extract_path_port(intent.objective)
        return (target, intent.type.value, path, port)

    def is_duplicate_intent(self, intent: Intent, asset_graph: AssetGraph) -> bool:
        """Return True when the Intent duplicates already-explored work.

        An Intent is dropped when, against a succeeded or skipped Intent:
        * its normalized (target, action, path, port) fingerprint matches exactly, or
        * its normalized objective is >= ``similarity_threshold`` similar for the
          same target.
        """
        fp = self.fingerprint(intent, asset_graph)
        normalized_objective = _normalize_text(intent.objective)
        for entry in self.intent_history:
            if entry.get("status") not in {"done", "skipped"}:
                continue
            if entry.get("fingerprint") == fp:
                return True
            if entry.get("target_asset_id") != intent.target_asset_id:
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
        if not output:
            return

        status = output.get("status")
        method = str(output.get("method", "GET")).upper()

        # port_scan output -> scanned_ports
        if "recon.port_scan" in tools and isinstance(status, str) and status == "ok":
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

        # HTTP output -> probed_endpoints
        http_tools = {"web.http_request", "web.http_probe", "web.fetch_headers"} & tools
        artex_http = {"artex_sdk.get", "artex_sdk.post", "artex_sdk.head", "artex_sdk.batch_probe"} & tools
        if http_tools or artex_http:
            if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
                url = output.get("url")
                if isinstance(url, str):
                    self.probed_endpoints.add((method, url, _url_port(url)))
            # batch_probe returns a list; handled via stdout shape below
            results = output.get("results")
            if isinstance(results, list):
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    item_status = item.get("status")
                    item_method = str(item.get("method", "GET")).upper()
                    item_url = item.get("url")
                    if isinstance(item_status, int) and not isinstance(item_status, bool) \
                            and 100 <= item_status <= 599 and isinstance(item_url, str):
                        self.probed_endpoints.add((item_method, item_url, _url_port(item_url)))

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
        open_ports = sorted({port for (h, port) in self.scanned_ports if h == target.lower().rstrip(".")})
        probed_paths = sorted({
            url_or_path for (method, url_or_path, port) in self.probed_endpoints
            if url_or_path and target.lower().rstrip(".") in url_or_path.lower()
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
