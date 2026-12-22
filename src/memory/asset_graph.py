"""NetworkX-backed Asset Graph with SQLite persistence."""

from dataclasses import asdict
from datetime import datetime, timezone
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
            incoming_key = finding_identity_key(incoming)
            for existing in self.storage.list_findings(finding.asset_id):
                if finding_identity_key(existing) == incoming_key:
                    incoming = merge_finding_payload(existing, incoming)
                    finding = _finding_from_payload(incoming)
                    break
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
}
_SEVERITY_RANK = {severity.value: rank for rank, severity in enumerate(FindingSeverity)}
_CONFIDENCE_RANK = {"unconfirmed": 0, "likely": 1, "certain": 2}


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
    return (str(finding.get("finding_type", "")).strip().casefold(),
            str(finding.get("asset_id", "")).strip(), selected)


def merge_finding_payload(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge duplicate observations while preserving canonical identity and evidence."""
    merged = dict(existing)
    merged_data = dict(existing.get("data") or {})
    for key, value in (incoming.get("data") or {}).items():
        prior = merged_data.get(key)
        if key.casefold() == "evidence" and isinstance(prior, str) and isinstance(value, str):
            if len(value.strip()) > len(prior.strip()):
                merged_data[key] = value
        elif key not in merged_data or prior in (None, "", [], {}):
            merged_data[key] = value
    merged["data"] = merged_data
    old_severity = str(existing.get("severity", "info"))
    new_severity = str(incoming.get("severity", "info"))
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
        key = finding_identity_key(finding)
        if key in indexes:
            index = indexes[key]
            result[index] = merge_finding_payload(result[index], finding)
        else:
            indexes[key] = len(result)
            result.append(dict(finding))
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
