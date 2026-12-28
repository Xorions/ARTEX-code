"""NetworkX-backed Asset Graph with SQLite persistence."""

from dataclasses import asdict
from datetime import datetime, timezone
import re
from typing import Any, Iterable
import threading
from uuid import uuid4

import networkx as nx

from src.agents.state import Finding, FindingSeverity, FindingStatus
from src.memory.storage import SQLiteStorage


class AssetGraph:
    """Manage discovered assets and their relationships."""

    def __init__(self, storage: SQLiteStorage) -> None:
        """Load graph nodes and edges from storage."""
        self.storage = storage
        self._lock = threading.RLock()
        self.graph = nx.MultiDiGraph()
        for node in storage.list_assets():
            self.graph.add_node(node["id"], node_type=node["node_type"], value=node["value"], **node["metadata"])
        for edge in storage.list_asset_edges():
            self.graph.add_edge(edge["source"], edge["target"], key=edge["relation"],
                                relation=edge["relation"], **edge["metadata"])

    def upsert_node(self, node_type: str, value: str, metadata: dict[str, Any] | None = None,
                    node_id: str | None = None) -> str:
        """Create or update a node identified by type and value; return its id."""
        metadata = dict(metadata or {})
        with self._lock:
            for existing_id, attrs in self.graph.nodes(data=True):
                if attrs.get("node_type") == node_type and attrs.get("value") == value:
                    node_id = existing_id
                    break
            node_id = node_id or str(uuid4())
            self.graph.add_node(node_id, node_type=node_type, value=value, **metadata)
            self.storage.upsert_asset(node_id, node_type, value, metadata)
            return node_id

    def add_edge(self, source: str, target: str, relation: str,
                 metadata: dict[str, Any] | None = None) -> None:
        """Add a directed relationship between existing graph nodes."""
        with self._lock:
            if source not in self.graph or target not in self.graph:
                raise KeyError("Both edge endpoints must already exist in the Asset Graph")
            metadata = dict(metadata or {})
            self.graph.add_edge(source, target, key=relation, relation=relation, **metadata)
            self.storage.upsert_asset_edge(source, target, relation, metadata)

    def add_finding(self, finding: Finding) -> Finding:
        """Persist a Finding once per stable identity and return its canonical entry."""
        with self._lock:
            incoming = _finding_payload(finding)
            incoming["finding_type"] = normalize_finding_type(incoming.get("finding_type"))
            incoming_key = finding_identity_key(incoming)
            for existing in self.storage.list_findings(finding.asset_id):
                if finding_identity_key(existing) == incoming_key:
                    incoming = merge_finding_payload(existing, incoming)
                    break
            finding = _finding_from_payload(incoming)
            attrs = self.graph.nodes.get(finding.asset_id)
            if attrs is None:
                self.upsert_node(finding.finding_type, finding.asset_id, {"finding_ids": [finding.id]}, finding.asset_id)
            else:
                existing = list(attrs.get("finding_ids", []))
                if finding.id not in existing:
                    existing.append(finding.id)
                attrs["finding_ids"] = existing
                self.storage.upsert_asset(finding.asset_id, attrs["node_type"], attrs["value"],
                                          {k: v for k, v in attrs.items() if k not in ("node_type", "value")})
            self.storage.save_finding(finding)
            return finding

    def get_node(self, asset_id: str) -> dict[str, Any] | None:
        """Return node attributes or None when the id is unknown."""
        with self._lock:
            return dict(self.graph.nodes[asset_id]) if asset_id in self.graph else None

    def has_node(self, asset_id: str) -> bool:
        """Return whether the graph contains an asset id."""
        with self._lock:
            return asset_id in self.graph

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-compatible snapshot of nodes and relationships."""
        with self._lock:
            return {"nodes": [{"id": key, **dict(attrs)} for key, attrs in self.graph.nodes(data=True)],
                    "edges": [{"source": source, "target": target, **dict(attrs)}
                              for source, target, attrs in self.graph.edges(data=True)]}


_IDENTITY_FIELDS = (
    "host", "hostname", "target", "url", "endpoint", "path", "port",
    "header", "header_name", "record_type", "parameter", "origin",
)
_VOLATILE_DATA_FIELDS = {
    "evidence", "message", "description", "detail", "timestamp", "created_at",
    "action_id", "action_log_id", "source_action_log_id", "intent_id",
    "action_ids", "occurrence_count",
}
_SEVERITY_RANK = {severity.value: rank for rank, severity in enumerate(FindingSeverity)}
_CONFIDENCE_RANK = {"unconfirmed": 0, "likely": 1, "certain": 2}
_CONNECTIVITY_FAILURE_RE = re.compile(
    r"connection refused|connection reset|connection timed out|timed out|"
    r"host unreachable|network unreachable|failed to resolve|could not resolve|"
    r"name resolution|dns (?:lookup|resolution) failed|no such host|nxdomain|"
    r"temporary failure in name resolution",
    re.IGNORECASE,
)
_CLOSED_PORT_RE = re.compile(r"\b(?:tcp|udp)\s+(?:closed|filtered)\b", re.IGNORECASE)
_FINDING_TYPE_ALIASES = {
    "http_endpoint": "endpoint",
    "http_endpoints": "endpoint",
    "httpendpoint": "endpoint",
    "web_endpoint": "endpoint",
    "openport": "open_port",
    "open_port_observation": "open_port",
}


def normalize_finding_type(finding_type: Any) -> str:
    """Return a canonical snake_case finding type with known aliases collapsed."""
    raw = str(finding_type or "").strip()
    if not raw:
        return ""
    normalized = re.sub(r"[^a-z0-9]+", "_", raw.casefold()).strip("_")
    return _FINDING_TYPE_ALIASES.get(normalized, normalized or raw.casefold())


def calibrate_finding_severity(finding_type: str, data: dict[str, Any], evidence: str,
                               severity: FindingSeverity) -> FindingSeverity:
    """Keep connectivity failures, DNS failures, and closed ports informational."""
    normalized_type = re.sub(r"[^a-z0-9]+", "_", finding_type.casefold()).strip("_")
    state = data.get("state", data.get("port_state", ""))
    closed_state = isinstance(state, str) and state.casefold() in {"closed", "filtered", "unreachable"}
    closed_category = any(token in normalized_type for token in (
        "closed_port", "port_closed", "connectivity_error", "connection_error", "dns_failure",
        "dns_error", "resolution_failure", "unreachable",
    ))
    dns_records = data.get("records")
    dns_no_records = "dns" in normalized_type and isinstance(dns_records, list) and not dns_records
    if (closed_state or closed_category or _CLOSED_PORT_RE.search(evidence)
            or dns_no_records or _CONNECTIVITY_FAILURE_RE.search(evidence)):
        return FindingSeverity.INFO
    return severity


def _safe_finding_severity(value: Any) -> FindingSeverity:
    """Return a supported severity, failing safely to informational for legacy data."""
    try:
        return value if isinstance(value, FindingSeverity) else FindingSeverity(value)
    except (TypeError, ValueError):
        return FindingSeverity.INFO


def finding_identity_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    """Build a deterministic identity from finding kind, asset, and stable detail."""
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    normalized_data = {str(key).casefold(): value for key, value in data.items()}
    selected = tuple(
        (key, _normalize_identity_value(normalized_data[key]))
        for key in _IDENTITY_FIELDS if key in normalized_data and normalized_data[key] not in (None, "")
    )
    if not selected:
        selected = tuple(sorted(
            (key, _normalize_identity_value(value))
            for key, value in normalized_data.items()
            if key not in _VOLATILE_DATA_FIELDS
        ))
    return (normalize_finding_type(finding.get("finding_type", "")),
            str(finding.get("asset_id", "")).strip(), selected)


def merge_finding_payload(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge duplicate observations while preserving canonical identity and evidence."""
    merged = dict(existing)
    merged["finding_type"] = normalize_finding_type(merged.get("finding_type"))
    existing_data = existing.get("data") if isinstance(existing.get("data"), dict) else {}
    incoming_data = incoming.get("data") if isinstance(incoming.get("data"), dict) else {}
    merged_data = dict(existing_data)
    for key, value in incoming_data.items():
        prior = merged_data.get(key)
        if key.casefold() == "evidence" and isinstance(prior, str) and isinstance(value, str):
            if len(value.strip()) > len(prior.strip()):
                merged_data[key] = value
        elif key not in merged_data or prior in (None, "", [], {}):
            merged_data[key] = value
    existing_ids = existing_data.get("action_ids", [])
    incoming_ids = incoming_data.get("action_ids", [])
    if not isinstance(existing_ids, list):
        existing_ids = []
    if not isinstance(incoming_ids, list):
        incoming_ids = []
    known_existing_ids = list(dict.fromkeys(
        action_id for action_id in [*existing_ids, existing.get("source_action_log_id")]
        if isinstance(action_id, str) and action_id
    ))
    known_incoming_ids = list(dict.fromkeys(
        action_id for action_id in [*incoming_ids, incoming.get("source_action_log_id")]
        if isinstance(action_id, str) and action_id
    ))
    provenance_ids = list(dict.fromkeys([*known_existing_ids, *known_incoming_ids]))
    existing_count = existing_data.get("occurrence_count", 1)
    incoming_count = incoming_data.get("occurrence_count", 1)
    untracked_counts = [
        max(0, count - len(ids)) for count, ids in ((existing_count, known_existing_ids),
                                                     (incoming_count, known_incoming_ids))
        if isinstance(count, int) and not isinstance(count, bool)
    ]
    merged_data["action_ids"] = provenance_ids
    merged_data["occurrence_count"] = len(provenance_ids) + max(untracked_counts, default=0)
    merged["data"] = merged_data
    old_severity = calibrate_finding_severity(
        str(existing.get("finding_type", "")), existing_data,
        str(existing_data.get("evidence", "")), _safe_finding_severity(existing.get("severity", "info")),
    ).value
    new_severity = calibrate_finding_severity(
        str(incoming.get("finding_type", "")), incoming_data,
        str(incoming_data.get("evidence", "")), _safe_finding_severity(incoming.get("severity", "info")),
    ).value
    merged["severity"] = old_severity
    if _SEVERITY_RANK.get(new_severity, -1) > _SEVERITY_RANK.get(old_severity, -1):
        merged["severity"] = new_severity
    old_confidence = str(existing.get("confidence", "unconfirmed"))
    new_confidence = str(incoming.get("confidence", "unconfirmed"))
    if _CONFIDENCE_RANK.get(new_confidence, -1) > _CONFIDENCE_RANK.get(old_confidence, -1):
        merged["confidence"] = new_confidence
    if incoming.get("status") == FindingStatus.VERIFIED.value:
        merged["status"] = FindingStatus.VERIFIED.value
    return merged


def deduplicate_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return one merged canonical payload per stable finding identity."""
    result: list[dict[str, Any]] = []
    indexes: dict[tuple[Any, ...], int] = {}
    for finding in findings:
        normalized = dict(finding)
        normalized["finding_type"] = normalize_finding_type(normalized.get("finding_type"))
        data = normalized.get("data") if isinstance(normalized.get("data"), dict) else {}
        normalized["severity"] = calibrate_finding_severity(
            str(normalized.get("finding_type", "")), data,
            str(data.get("evidence", "")), _safe_finding_severity(normalized.get("severity", "info")),
        ).value
        key = finding_identity_key(normalized)
        if key in indexes:
            index = indexes[key]
            result[index] = merge_finding_payload(result[index], normalized)
        else:
            indexes[key] = len(result)
            result.append(normalized)
    return result


def _finding_payload(finding: Finding) -> dict[str, Any]:
    payload = asdict(finding)
    payload["severity"] = finding.severity.value
    payload["status"] = finding.status.value
    payload["created_at"] = finding.created_at.isoformat()
    return payload


def _finding_from_payload(payload: dict[str, Any]) -> Finding:
    created_at = payload.get("created_at")
    return Finding(
        id=payload["id"], source_intent_id=payload.get("source_intent_id", ""),
        source_action_log_id=payload.get("source_action_log_id"), asset_id=payload["asset_id"],
        finding_type=payload["finding_type"], severity=payload.get("severity", "info"),
        confidence=payload.get("confidence", "unconfirmed"), data=payload.get("data", {}),
        status=payload.get("status", "new"),
        created_at=datetime.fromisoformat(created_at) if isinstance(created_at, str) else datetime.now(timezone.utc),
    )


def _normalize_identity_value(value: Any) -> Any:
    if isinstance(value, dict):
        return tuple(sorted((str(key).casefold(), _normalize_identity_value(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple, set)):
        return tuple(sorted((_normalize_identity_value(item) for item in value), key=repr))
    if isinstance(value, str):
        normalized = value.strip().casefold().rstrip("/")
        if normalized.isdigit():
            return int(normalized)
        return normalized
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value).strip().casefold()
