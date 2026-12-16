"""Unit tests for canonical state contracts."""

from datetime import datetime, timezone

import pytest

from src.agents.state import ActionLog, ActionStatus, Finding, FindingSeverity, Intent, IntentType


def test_state_defaults_and_enum_normalization() -> None:
    intent = Intent(type="recon", target_asset_id="asset-1")
    action = ActionLog(intent_id=intent.id, status="success")
    finding = Finding(source_action_log_id=action.id, asset_id="asset-1", finding_type="open_port",
                      severity="high", confidence="likely")
    assert intent.max_retries == 3
    assert intent.type is IntentType.RECON
    assert action.status is ActionStatus.SUCCESS
    assert finding.severity is FindingSeverity.HIGH
    assert intent.created_at.tzinfo is not None


@pytest.mark.parametrize("kwargs", [
    {"target_asset_id": "", "priority": 2},
    {"target_asset_id": "asset", "priority": 0},
    {"target_asset_id": "asset", "max_retries": 4},
])
def test_intent_rejects_invalid_contract(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        Intent(**kwargs)


def test_finding_requires_action_evidence_except_scope_seed() -> None:
    with pytest.raises(ValueError):
        Finding(asset_id="asset", finding_type="open_port")
    seed = Finding(asset_id="asset", finding_type="seed_target", data={"source": "scope_seed"})
    assert seed.source_action_log_id is None


def test_datetime_can_be_supplied() -> None:
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    assert Intent(target_asset_id="asset", created_at=now).created_at == now
