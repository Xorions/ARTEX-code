"""Action history queries for anti-loop and circuit-breaker behavior."""

from uuid import uuid4

from src.agents.state import ActionLog, ActionStatus, Intent
from src.memory.storage import SQLiteStorage


class ExplorationGraph:
    """Persist action history and query prior attempts."""

    def __init__(self, storage: SQLiteStorage, run_id: str | None = None) -> None:
        """Bind exploration history to storage and one isolated run identity."""
        self.storage = storage
        self.run_id = run_id or str(uuid4())

    def record_intent(self, intent: Intent) -> None:
        """Persist an Intent so its target can scope history queries."""
        self.storage.save_intent(intent)

    def add_action(self, action_log: ActionLog) -> None:
        """Persist an ActionLog and associate its script hash with this run."""
        self.storage.save_action_log(action_log)
        if action_log.script_hash:
            intent = self.storage.get_intent(action_log.intent_id)
            target_asset_id = intent.get("target_asset_id") if intent else None
            if isinstance(target_asset_id, str) and target_asset_id:
                self.storage.record_run_script_hash(
                    self.run_id, target_asset_id, action_log.script_hash, action_log.id)

    def has_run_script(self, target_asset_id: str, script_hash: str) -> bool:
        """Check whether a script hash was already recorded for this target in this run."""
        return self.storage.has_run_script_hash(self.run_id, target_asset_id, script_hash)

    def recent_actions(self, intent_id: str, limit: int = 3) -> list[dict[str, object]]:
        """Return the most recent actions for an Intent, oldest first."""
        if limit < 1:
            raise ValueError("limit must be positive")
        return self.storage.list_action_logs(intent_id)[-limit:]

    def circuit_breaker_tripped(self, intent_id: str) -> bool:
        """Return true when the latest three actions share the same error signature."""
        actions = self.recent_actions(intent_id, 3)
        if len(actions) < 3:
            return False
        signatures = [item["error_signature"] for item in actions]
        return signatures[0] is not None and signatures[0] == signatures[1] == signatures[2]

    def summary(self, target_asset_id: str | None = None) -> dict[str, object]:
        """Summarize action counts and outcomes, optionally for one asset."""
        logs = self.storage.list_action_logs()
        if target_asset_id is not None:
            logs = [log for log in logs
                    if (intent := self.storage.get_intent(log["intent_id"]))
                    and intent["target_asset_id"] == target_asset_id]
        counts: dict[str, int] = {}
        for log in logs:
            counts[log["status"]] = counts.get(log["status"], 0) + 1
        return {"action_count": len(logs), "status_counts": counts}
