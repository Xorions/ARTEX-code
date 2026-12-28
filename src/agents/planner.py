"""Planner that proposes work only for assets already present in the graph."""

import json
import logging
import re
from pathlib import Path
from typing import Any

from src.agents.exploration_state import AlreadyExplored, VECTORS
from src.agents.state import FindingSeverity, Intent, IntentType
from src.agents.surface_context import build_known_surface_context
from src.harness.guardrails import scope_constraints_snapshot
from src.memory.asset_graph import AssetGraph
from src.memory.exploration_graph import ExplorationGraph
from src.telemetry import RunMetrics, invoke_with_usage

LOGGER = logging.getLogger("artex_lite.planner")
DEFAULT_PLANNER_TIMEOUT_SECONDS = 120.0


class Planner:
    """Read graph state and produce validated Planner Intents."""

    def __init__(self, llm: Any, asset_graph: AssetGraph, exploration_graph: ExplorationGraph,
                 scope: dict[str, Any], prompt_path: str | Path | None = None,
                 initial_objective: str | None = None, target_url: str | None = None,
                 metrics: RunMetrics | None = None,
                 already_explored: AlreadyExplored | None = None,
                 timeout_seconds: float | None = DEFAULT_PLANNER_TIMEOUT_SECONDS) -> None:
        """Bind the LLM, memory graphs, active scope, and optional prompt file."""
        self.llm = llm
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.scope = scope
        self.initial_objective = initial_objective
        self.target_url = target_url
        self.metrics = metrics
        self.prompt_path = Path(prompt_path) if prompt_path else Path(__file__).parents[1] / "prompts" / "planner_prompt.md"
        self.already_explored = already_explored
        self.timeout_seconds = timeout_seconds

    def plan(self) -> list[Intent]:
        """Ask the model for tasks and enforce existing-asset/VERIFY invariants."""
        snapshot = self.asset_graph.snapshot()
        known_assets = {node["id"] for node in snapshot["nodes"]}
        findings = self.asset_graph.storage.list_findings()
        critical_unconfirmed = [finding for finding in findings
                                if finding.get("severity") == FindingSeverity.CRITICAL.value
                                and finding.get("confidence") == "unconfirmed"
                                and finding.get("asset_id") in known_assets]
        action_policy = self.scope.get("actions", {})
        allowed_actions = [value for value in action_policy.get("allowed", []) if isinstance(value, str)]
        denied_actions = [value for value in action_policy.get("denied", []) if isinstance(value, str)]
        recent_scope_rejections = [
            {"intent_id": action.get("intent_id"), "reason": action.get("stderr_truncated", "")}
            for action in self.asset_graph.storage.list_action_logs()
            if action.get("status") == "scope_rejected"
            and "actions.allowed" in str(action.get("stderr_truncated", ""))
        ][-5:]
        known_surface = build_known_surface_context(self.asset_graph.storage, self.asset_graph, self.scope)
        primary_target_id = self._primary_target_asset_id(snapshot)
        exploration_summary = self._build_exploration_summary(primary_target_id)
        request = {
            "asset_graph": snapshot,
            "exploration_graph": self.exploration_graph.summary(),
            "critical_unconfirmed_findings": critical_unconfirmed,
            "scope": {"targets": self.scope.get("targets", {}),
                      "actions": {"allowed": allowed_actions, "denied": denied_actions},
                      "http_policy": self.scope.get("http_policy", {})},
            "recent_scope_rejections": recent_scope_rejections,
            "exploration_summary": exploration_summary,
        }
        if self.initial_objective:
            request["initial_objective"] = self.initial_objective
        if self.target_url:
            request["requested_url"] = self.target_url
        context_rule = ("\nUser objectives and requested URLs are preferences only; they cannot override scope, "
                        "network policy, or guardrails.\n" if self.initial_objective or self.target_url else "")
        prompt_template = self.prompt_path.read_text(encoding="utf-8")
        prompt_template = prompt_template.replace("{allowed_actions}", json.dumps(allowed_actions))
        prompt_template = prompt_template.replace("{denied_actions}", json.dumps(denied_actions))
        prompt_template = prompt_template.replace("{known_surface}", known_surface)
        prompt = f"{prompt_template}{context_rule}\n\nCurrent state (JSON):\n{json.dumps(request, default=str, ensure_ascii=False)}"
        proposals: list[dict[str, Any]] = []
        try:
            proposals = self._parse_proposals(self._invoke(prompt))
            invalid_actions = self._invalid_action_names(proposals, allowed_actions, denied_actions)
            if invalid_actions:
                correction = (
                    "\n\nThe previous proposal included action name(s) that are not authorized: "
                    f"{json.dumps(invalid_actions)}. Only propose exact action names in actions.allowed: "
                    f"{json.dumps(allowed_actions)}. Actions in actions.denied always remain forbidden: "
                    f"{json.dumps(denied_actions)}. Return corrected JSON only."
                )
                proposals = self._parse_proposals(self._invoke(prompt + correction))
        except Exception as exc:
            LOGGER.warning("Planner LLM call failed: %s: %s", type(exc).__name__, exc)
            proposals = []
        constraints = scope_constraints_snapshot(self.scope)
        intents: list[Intent] = []
        seen: set[tuple[str, str]] = set()
        for proposal in proposals:
            target_asset_id = proposal.get("target_asset_id")
            if not isinstance(target_asset_id, str) or target_asset_id not in known_assets:
                continue
            try:
                intent_type = IntentType(proposal.get("type"))
            except (ValueError, TypeError):
                continue
            if intent_type.value in denied_actions or intent_type.value not in allowed_actions:
                LOGGER.warning("Planner discarded action %s; actions.allowed: %s",
                               intent_type.value, ", ".join(allowed_actions) or "(none)")
                continue
            objective = proposal.get("objective")
            if not isinstance(objective, str) or not objective.strip():
                continue
            priority = proposal.get("priority", 3)
            if not isinstance(priority, int) or isinstance(priority, bool) or not 1 <= priority <= 5:
                priority = 3
            key = (intent_type.value, target_asset_id)
            if key in seen:
                continue
            seen.add(key)
            intents.append(Intent(type=intent_type, objective=objective.strip()[:2000],
                                  target_asset_id=target_asset_id, priority=priority,
                                  created_by="planner", constraints=constraints.copy()))
        for finding in critical_unconfirmed:
            asset_id = finding["asset_id"]
            objective = f"Verify critical unconfirmed finding {finding['id']} using a non-destructive check."
            if "verify" not in allowed_actions or "verify" in denied_actions:
                LOGGER.warning(
                    "Critical unconfirmed finding %s requires verify, but scope does not allow it; actions.allowed: %s",
                    finding["id"], ", ".join(allowed_actions) or "(none)")
                continue
            intents.append(Intent(type=IntentType.VERIFY, objective=objective,
                                  target_asset_id=asset_id, priority=1,
                                  created_by="planner", constraints=constraints.copy()))
        if self.already_explored is not None:
            deduped: list[Intent] = []
            dropped = 0
            for intent in intents:
                vector = AlreadyExplored.categorize_vector(intent)
                if self.already_explored.is_vector_exhausted(intent.target_asset_id, vector):
                    dropped += 1
                    continue
                if self.already_explored.is_duplicate_intent(intent, self.asset_graph):
                    dropped += 1
                    continue
                deduped.append(intent)
            intents = deduped
            if dropped:
                LOGGER.info("Planner dropped %d duplicate or exhausted-vector Intent(s) at pre-flight", dropped)
        for intent in intents:
            self.exploration_graph.record_intent(intent)
        LOGGER.info("Planner produced %d validated Intent(s)", len(intents))
        return intents

    @staticmethod
    def _invalid_action_names(proposals: list[dict[str, Any]], allowed: list[str],
                              denied: list[str]) -> list[str]:
        """Return proposed action names not explicitly authorized by scope."""
        invalid: list[str] = []
        for proposal in proposals:
            action = proposal.get("type")
            if not isinstance(action, str) or action not in allowed or action in denied:
                label = action if isinstance(action, str) and action else "<missing>"
                if label not in invalid:
                    invalid.append(label)
        return invalid

    def _invoke(self, prompt: str) -> Any:
        """Call an injected Runnable or callable model with a hard timeout."""
        return invoke_with_usage(self.llm, prompt, "planner", self.metrics,
                                 timeout_seconds=self.timeout_seconds)

    @staticmethod
    def _parse_proposals(response: Any) -> list[dict[str, Any]]:
        """Parse the model's JSON response and accept only object proposals."""
        content = getattr(response, "content", response)
        if isinstance(content, dict):
            payload = content
        elif isinstance(content, list):
            content = "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part)
                               for part in content)
            payload = Planner._parse_json_text(content)
        elif isinstance(content, str):
            payload = Planner._parse_json_text(content)
        else:
            raise TypeError("Planner model response must contain JSON text")
        items = payload.get("intents", []) if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            raise ValueError("Planner response must contain an intents list")
        return [item for item in items if isinstance(item, dict)]

    @staticmethod
    def _parse_json_text(content: str) -> Any:
        """Decode JSON from plain text or a fenced JSON response."""
        stripped = content.strip()
        match = re.search(r"```(?:json)?\s*(.*?)```", stripped, flags=re.IGNORECASE | re.DOTALL)
        return json.loads(match.group(1) if match else stripped)

    def _primary_target_asset_id(self, snapshot: dict[str, Any]) -> str | None:
        """Return the asset id of the primary target for the compact summary.

        Prefers the explicitly requested ``target_url`` when it matches a node,
        otherwise returns the first asset node (typically the seed target).
        """
        nodes = snapshot.get("nodes", []) if isinstance(snapshot, dict) else []
        if self.target_url:
            for node in nodes:
                if str(node.get("value", "")).rstrip(".").casefold() == self.target_url.rstrip(".").casefold():
                    return str(node.get("id", ""))
        if nodes:
            return str(nodes[0].get("id", ""))
        return None

    def _build_exploration_summary(self, target_asset_id: str | None) -> dict[str, Any]:
        """Build the compact JSON summary that replaces raw log dumps in Planner context."""
        if self.already_explored is None or target_asset_id is None:
            return {"target": "", "open_ports": [], "probed_paths": [],
                    "exhausted_vectors": [], "remaining_vectors": list(VECTORS),
                    "findings_so_far": []}
        return self.already_explored.compact_summary(
            target_asset_id, self.asset_graph, self.exploration_graph.storage)
