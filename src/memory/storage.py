"""SQLite persistence for canonical state and both graph structures."""

import json
import sqlite3
import threading
from dataclasses import asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from src.agents.state import ActionLog, Finding, Intent


def _json_default(value: Any) -> str:
    """Serialize enum and datetime values stored in JSON columns."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Cannot serialize {type(value).__name__}")


class SQLiteStorage:
    """Small SQLite repository used as durable storage for graph data."""

    def __init__(self, database: str | Path = "artex_memory.sqlite3") -> None:
        """Open the database and create its schema if needed."""
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(self.database, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self._initialize()

    def _initialize(self) -> None:
        """Create relational tables and indexes idempotently."""
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS intents (id TEXT PRIMARY KEY, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS action_logs (id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, data TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS action_logs_intent_idx ON action_logs(intent_id);
            CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, data TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS findings_asset_idx ON findings(asset_id);
            CREATE TABLE IF NOT EXISTS assets (id TEXT PRIMARY KEY, node_type TEXT NOT NULL, value TEXT NOT NULL, metadata TEXT NOT NULL);
            CREATE UNIQUE INDEX IF NOT EXISTS assets_identity_idx ON assets(node_type, value);
            CREATE TABLE IF NOT EXISTS asset_edges (source TEXT NOT NULL, target TEXT NOT NULL, relation TEXT NOT NULL, metadata TEXT NOT NULL, PRIMARY KEY(source, target, relation));
            CREATE TABLE IF NOT EXISTS run_metrics (run_id TEXT PRIMARY KEY, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS run_script_hashes (
                run_id TEXT NOT NULL, target_asset_id TEXT NOT NULL, script_hash TEXT NOT NULL,
                action_log_id TEXT NOT NULL, PRIMARY KEY (run_id, target_asset_id, script_hash)
            );
        """)
        self.connection.commit()

    @staticmethod
    def _payload(value: Any) -> str:
        """Convert a dataclass instance to JSON."""
        return json.dumps(asdict(value), default=_json_default, ensure_ascii=False)

    @staticmethod
    def _decode(value: str) -> dict[str, Any]:
        """Decode a JSON payload from SQLite."""
        return json.loads(value)

    def save_intent(self, intent: Intent) -> None:
        """Insert or replace an Intent."""
        with self._lock:
            self.connection.execute("INSERT OR REPLACE INTO intents VALUES (?, ?)", (intent.id, self._payload(intent)))
            self.connection.commit()

    def get_intent(self, intent_id: str) -> dict[str, Any] | None:
        """Return a stored Intent payload, or None when absent."""
        with self._lock:
            row = self.connection.execute("SELECT data FROM intents WHERE id=?", (intent_id,)).fetchone()
            return self._decode(row[0]) if row else None

    def list_intents(self) -> list[dict[str, Any]]:
        """Return stored Intents in insertion/update order, oldest first."""
        with self._lock:
            rows = self.connection.execute("SELECT data FROM intents ORDER BY rowid")
            return [self._decode(row[0]) for row in rows]

    def save_action_log(self, action_log: ActionLog) -> None:
        """Insert or replace an ActionLog."""
        with self._lock:
            self.connection.execute("INSERT OR REPLACE INTO action_logs VALUES (?, ?, ?)",
                                    (action_log.id, action_log.intent_id, self._payload(action_log)))
            self.connection.commit()

    def get_action_log(self, action_log_id: str) -> dict[str, Any] | None:
        """Return an ActionLog payload, or None when absent."""
        with self._lock:
            row = self.connection.execute("SELECT data FROM action_logs WHERE id=?", (action_log_id,)).fetchone()
            return self._decode(row[0]) if row else None

    def list_action_logs(self, intent_id: str | None = None) -> list[dict[str, Any]]:
        """Return action logs ordered by execution timestamp and id."""
        query = "SELECT data FROM action_logs"
        params: tuple[Any, ...] = ()
        if intent_id is not None:
            query += " WHERE intent_id=?"
            params = (intent_id,)
        query += " ORDER BY rowid"
        with self._lock:
            return [self._decode(row[0]) for row in self.connection.execute(query, params)]

    def record_run_script_hash(self, run_id: str, target_asset_id: str, script_hash: str,
                               action_log_id: str) -> None:
        """Associate an executed or rejected script with its active run only."""
        with self._lock:
            self.connection.execute(
                "INSERT OR IGNORE INTO run_script_hashes VALUES (?, ?, ?, ?)",
                (run_id, target_asset_id, script_hash, action_log_id),
            )
            self.connection.commit()

    def has_run_script_hash(self, run_id: str, target_asset_id: str, script_hash: str) -> bool:
        """Check script identity within one run without considering older runs."""
        with self._lock:
            row = self.connection.execute(
                "SELECT 1 FROM run_script_hashes WHERE run_id=? AND target_asset_id=? AND script_hash=? LIMIT 1",
                (run_id, target_asset_id, script_hash),
            ).fetchone()
            return row is not None

    def save_finding(self, finding: Finding) -> None:
        """Insert or replace a Finding."""
        with self._lock:
            self.connection.execute("INSERT OR REPLACE INTO findings VALUES (?, ?, ?)",
                                    (finding.id, finding.asset_id, self._payload(finding)))
            self.connection.commit()

    def list_findings(self, asset_id: str | None = None) -> list[dict[str, Any]]:
        """Return findings, optionally filtered by asset id."""
        with self._lock:
            if asset_id is None:
                rows = self.connection.execute("SELECT data FROM findings ORDER BY rowid")
            else:
                rows = self.connection.execute("SELECT data FROM findings WHERE asset_id=? ORDER BY rowid", (asset_id,))
            return [self._decode(row[0]) for row in rows]

    def upsert_asset(self, asset_id: str, node_type: str, value: str, metadata: dict[str, Any]) -> None:
        """Persist an asset node."""
        with self._lock:
            self.connection.execute("INSERT INTO assets VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET node_type=excluded.node_type, value=excluded.value, metadata=excluded.metadata",
                                    (asset_id, node_type, value, json.dumps(metadata, default=_json_default)))
            self.connection.commit()

    def list_assets(self) -> list[dict[str, Any]]:
        """Load all asset nodes as dictionaries."""
        with self._lock:
            return [{"id": row[0], "node_type": row[1], "value": row[2], "metadata": json.loads(row[3])}
                    for row in self.connection.execute("SELECT id,node_type,value,metadata FROM assets")]

    def upsert_asset_edge(self, source: str, target: str, relation: str, metadata: dict[str, Any] | None = None) -> None:
        """Persist or update a directed asset relationship."""
        with self._lock:
            self.connection.execute("INSERT INTO asset_edges VALUES (?, ?, ?, ?) ON CONFLICT(source,target,relation) DO UPDATE SET metadata=excluded.metadata",
                                    (source, target, relation, json.dumps(metadata or {}, default=_json_default)))
            self.connection.commit()

    def list_asset_edges(self) -> list[dict[str, Any]]:
        """Load all persisted asset relationships."""
        with self._lock:
            return [{"source": row[0], "target": row[1], "relation": row[2], "metadata": json.loads(row[3])}
                    for row in self.connection.execute("SELECT source,target,relation,metadata FROM asset_edges")]

    def save_run_metrics(self, metrics: dict[str, Any]) -> None:
        """Persist the finalized usage and timing summary for one run."""
        with self._lock:
            self.connection.execute("INSERT OR REPLACE INTO run_metrics VALUES (?, ?)",
                                    (metrics["run_id"], json.dumps(metrics, ensure_ascii=False)))
            self.connection.commit()

    def latest_run_metrics(self) -> dict[str, Any] | None:
        """Return the most recently saved run summary, if available."""
        with self._lock:
            row = self.connection.execute("SELECT data FROM run_metrics ORDER BY rowid DESC LIMIT 1").fetchone()
            return self._decode(row[0]) if row else None

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self.connection.close()

    def __enter__(self) -> "SQLiteStorage":
        """Allow storage to be used as a context manager."""
        return self

    def __exit__(self, *_: object) -> None:
        """Close storage when leaving a context manager."""
        self.close()
