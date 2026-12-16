"""NetworkX-backed Asset Graph with SQLite persistence."""

from typing import Any
import threading
from uuid import uuid4

import networkx as nx

from src.agents.state import Finding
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

    def add_finding(self, finding: Finding) -> None:
        """Persist a Finding and attach its evidence to the relevant asset node."""
        with self._lock:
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
