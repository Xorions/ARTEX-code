"""Unit tests for the session-level AlreadyExplored exploration state."""

import json
from types import SimpleNamespace

import pytest

from src.agents.exploration_state import AlreadyExplored, VECTORS
from src.agents.state import Intent, IntentStatus, IntentType
from src.memory.asset_graph import AssetGraph
from src.memory.storage import SQLiteStorage


def _assets() -> tuple[AssetGraph, str, SQLiteStorage]:
    storage = SQLiteStorage(":memory:")
    assets = AssetGraph(storage)
    asset_id = assets.upsert_node("host", "api.example.test")
    return assets, asset_id, storage


def _scan_action(host: str = "api.example.test") -> SimpleNamespace:
    return SimpleNamespace(
        tools_used=["recon.port_scan"],
        stdout_truncated=json.dumps({
            "host": host, "status": "ok",
            "ports": [{"port": 3000, "protocol": "tcp", "state": "open", "service": "http"}],
        }),
    )


def _http_action() -> SimpleNamespace:
    return SimpleNamespace(
        tools_used=["web.http_request"],
        stdout_truncated=json.dumps({"url": "http://api.example.test:3000/rest/health",
                                     "status": 200, "method": "GET", "error": None}),
    )


def test_records_scanned_ports_and_capabilities_from_successful_action() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports", target_asset_id=asset_id)
    state.record_successful_action(_scan_action(), intent, assets)
    assert ("api.example.test", 3000) in state.scanned_ports
    assert state.executed_capabilities[asset_id]["recon.port_scan"] == 1


def test_records_probed_endpoints_from_successful_http_action() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.ENUM, objective="Probe /rest/health",
                    target_asset_id=asset_id)
    state.record_successful_action(_http_action(), intent, assets)
    assert ("GET", "http://api.example.test:3000/rest/health", 3000) in state.probed_endpoints


def test_exact_fingerprint_duplicate_is_dropped() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                    target_asset_id=asset_id)
    state.record_intent(intent, assets, status="done")
    duplicate = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                       target_asset_id=asset_id)
    assert state.is_duplicate_intent(duplicate, assets) is True


def test_similarity_above_threshold_is_dropped() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                    target_asset_id=asset_id)
    state.record_intent(intent, assets, status="done")
    similar = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test now",
                     target_asset_id=asset_id)
    assert state.is_duplicate_intent(similar, assets) is True


def test_similarity_below_threshold_is_not_dropped() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                    target_asset_id=asset_id)
    state.record_intent(intent, assets, status="done")
    different = Intent(type=IntentType.RECON, objective="Resolve DNS for api.example.test",
                       target_asset_id=asset_id)
    assert state.is_duplicate_intent(different, assets) is False


def test_only_done_or_skipped_intents_count_for_similarity() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                    target_asset_id=asset_id)
    # Pending intents must not trigger similarity-based dedup.
    state.record_intent(intent, assets, status="pending")
    similar = Intent(type=IntentType.SCAN, objective="Scan ports on api.example.test",
                     target_asset_id=asset_id)
    assert state.is_duplicate_intent(similar, assets) is False


def test_vector_exhaustion_after_two_skips() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    assert state.is_vector_exhausted(asset_id, "port_scan") is False
    assert state.note_vector_skip(asset_id, "port_scan") is False
    assert state.note_vector_skip(asset_id, "port_scan") is True
    assert state.is_vector_exhausted(asset_id, "port_scan") is True
    assert state.remaining_vectors(asset_id) == ["dir_enum", "header_check", "endpoint_probe"]


def test_consecutive_vector_skip_streak_resets_on_progress() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    state.note_vector_skip(asset_id, "port_scan")
    state.note_vector_progress(asset_id, "port_scan")
    state.note_vector_skip(asset_id, "port_scan")
    assert state.is_vector_exhausted(asset_id, "port_scan") is False
    assert state.note_vector_skip(asset_id, "port_scan") is True
    assert state.is_vector_exhausted(asset_id, "port_scan") is True
    # Exhaustion is terminal for the session even if later progress is observed.
    state.note_vector_progress(asset_id, "port_scan")
    assert state.is_vector_exhausted(asset_id, "port_scan") is True


def test_all_vectors_exhausted_clean_finish() -> None:
    assets, asset_id, _ = _assets()
    state = AlreadyExplored()
    assert state.all_vectors_exhausted([asset_id]) is False
    for vector in VECTORS:
        for _ in range(2):
            state.note_vector_skip(asset_id, vector)
    assert state.all_vectors_exhausted([asset_id]) is True


def test_compact_summary_shape() -> None:
    assets, asset_id, storage = _assets()
    state = AlreadyExplored()
    intent = Intent(type=IntentType.SCAN, objective="Scan ports", target_asset_id=asset_id)
    state.record_successful_action(_scan_action(), intent, assets)
    summary = state.compact_summary(asset_id, assets, storage)
    assert set(summary) == {"target", "open_ports", "probed_paths", "exhausted_vectors",
                            "remaining_vectors", "findings_so_far"}
    assert summary["target"] == "api.example.test"
    assert summary["open_ports"] == [3000]
    assert summary["remaining_vectors"] == list(VECTORS)
    assert summary["findings_so_far"] == []
