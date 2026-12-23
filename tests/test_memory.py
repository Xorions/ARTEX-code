"""Unit tests for SQLite storage and graph wrappers."""

from src.agents.state import ActionLog, ActionStatus, Finding, Intent
from src.memory.asset_graph import AssetGraph, deduplicate_findings
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage


def test_storage_round_trip_for_contract_entities(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "memory.sqlite")
    intent = Intent(target_asset_id="a1")
    log = ActionLog(intent_id=intent.id, script_hash="abc", status=ActionStatus.ERROR,
                    error_signature="Timeout:nmap", stderr_truncated="timeout")
    finding = Finding(source_intent_id=intent.id, source_action_log_id=log.id, asset_id="a1",
                      finding_type="open_port")
    storage.save_intent(intent)
    storage.save_action_log(log)
    storage.save_finding(finding)
    assert storage.get_intent(intent.id)["target_asset_id"] == "a1"
    assert storage.get_action_log(log.id)["error_signature"] == "Timeout:nmap"
    assert storage.list_findings("a1")[0]["id"] == finding.id
    storage.close()
    reloaded = SQLiteStorage(tmp_path / "memory.sqlite")
    assert len(reloaded.list_action_logs(intent.id)) == 1
    reloaded.close()


def test_asset_graph_persists_nodes_edges_and_findings(tmp_path) -> None:
    store = SQLiteStorage(tmp_path / "assets.sqlite")
    graph = AssetGraph(store)
    host = graph.upsert_node("host", "host.example")
    port = graph.upsert_node("port", "443")
    assert graph.upsert_node("host", "host.example") == host
    graph.add_edge(host, port, "has_port")
    finding = Finding(source_action_log_id="log1", asset_id=host, finding_type="open_port")
    graph.add_finding(finding)
    loaded = AssetGraph(store)
    assert loaded.has_node(host)
    assert loaded.graph.has_edge(host, port, key="has_port")
    assert finding.id in loaded.get_node(host)["finding_ids"]


def test_report_dedup_counts_legacy_findings_by_distinct_action_ids() -> None:
    findings = [
        {"id": "finding-a", "asset_id": "asset", "finding_type": "open_port", "severity": "low",
         "source_action_log_id": "action-a", "data": {"port": 3000, "evidence": "3000/tcp open"}},
        {"id": "finding-b", "asset_id": "asset", "finding_type": "OPEN_PORT", "severity": "medium",
         "source_action_log_id": "action-b", "data": {"port": "3000", "evidence": "3000/tcp open http"}},
    ]

    deduplicated = deduplicate_findings(findings)

    assert len(deduplicated) == 1
    assert deduplicated[0]["data"]["occurrence_count"] == 2
    assert deduplicated[0]["data"]["action_ids"] == ["action-a", "action-b"]


def test_script_hash_deduplication_is_scoped_to_run_id() -> None:
    store = SQLiteStorage(":memory:")
    old_intent = Intent(target_asset_id="asset-1")
    store.save_intent(old_intent)
    store.save_action_log(ActionLog(intent_id=old_intent.id, script_hash="same-script"))

    first_run = ExplorationGraph(store, run_id="run-one")
    assert not first_run.has_run_script("asset-1", "same-script")
    current_intent = Intent(target_asset_id="asset-1")
    first_run.record_intent(current_intent)
    first_run.add_action(ActionLog(intent_id=current_intent.id, script_hash="same-script"))
    assert first_run.has_run_script("asset-1", "same-script")
    resumed_run = ExplorationGraph(store, run_id="run-one")
    assert resumed_run.has_run_script("asset-1", "same-script")

    second_run = ExplorationGraph(store, run_id="run-two")
    assert not second_run.has_run_script("asset-1", "same-script")
    second_intent = Intent(target_asset_id="asset-1")
    second_run.record_intent(second_intent)
    second_run.add_action(ActionLog(intent_id=second_intent.id, script_hash="same-script"))
    assert second_run.has_run_script("asset-1", "same-script")
    store.close()


def test_exploration_anti_loop_and_circuit_breaker(tmp_path) -> None:
    store = SQLiteStorage(tmp_path / "exploration.sqlite")
    graph = ExplorationGraph(store)
    intent = Intent(target_asset_id="asset-1")
    graph.record_intent(intent)
    assert not graph.circuit_breaker_tripped(intent.id)
    for n in range(3):
        graph.add_action(ActionLog(id=f"log-{n}", intent_id=intent.id, script_hash="same",
                                   status=ActionStatus.ERROR, error_signature="Timeout:nmap",
                                   attempt_number=n + 1))
        assert graph.has_run_script("asset-1", "same")
        if n < 2:
            assert not graph.circuit_breaker_tripped(intent.id)
    assert graph.circuit_breaker_tripped(intent.id)
    assert graph.summary("asset-1")["action_count"] == 3


def test_circuit_breaker_requires_consecutive_identical_errors(tmp_path) -> None:
    store = SQLiteStorage(tmp_path / "varied.sqlite")
    graph = ExplorationGraph(store)
    intent = Intent(target_asset_id="asset")
    graph.record_intent(intent)
    for index, signature in enumerate(("Timeout:x", "ValueError:x", "Timeout:x"), start=1):
        graph.add_action(ActionLog(intent_id=intent.id, script_hash=str(index),
                                   status=ActionStatus.ERROR, error_signature=signature,
                                   attempt_number=index))
    assert not graph.circuit_breaker_tripped(intent.id)
