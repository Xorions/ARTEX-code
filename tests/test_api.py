"""FastAPI endpoint tests using temporary project state and TestClient."""

import logging
import json
import threading
import time
from datetime import date, timedelta
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from config.settings import Settings
from src.agents.state import ActionLog, ActionStatus, Finding, FindingSeverity, FindingStatus
from src.memory.asset_graph import AssetGraph
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage
from src.web.api import RunController, StartRunRequest, create_app
from src.telemetry import invoke_with_usage


def _scope() -> dict[str, Any]:
    today = date.today()
    return {
        "version": 1,
        "engagement": {"name": "api-test", "authorized_by": "unit tester",
                       "authorization_ref": "authorization.pdf",
                       "start_date": (today - timedelta(days=1)).isoformat(),
                       "end_date": (today + timedelta(days=5)).isoformat()},
        "targets": {"allowed": [{"type": "domain", "value": "*.example.test"}],
                    "denied": [{"type": "domain", "value": "private.example.test"}]},
        "actions": {"allowed": ["recon", "scan", "verify"], "denied": ["exploit_execute", "dos"]},
        "http_policy": {"allowed_methods": ["GET", "HEAD", "OPTIONS"],
                        "follow_redirects": True, "max_redirects": 2},
        "rate_limits": {"requests_per_second": 4, "max_concurrent_connections": 4},
        "sandbox_network": {"mode": "none", "egress_allowlist": [], "deny_host_network": True},
        "escalation": {"on_circuit_breaker_trip": "pause_and_notify", "notify_channel": "unit"},
    }


def _project(root: Path, scope: dict[str, Any] | None = None) -> tuple[Path, Settings]:
    (root / "config").mkdir(parents=True)
    (root / "workspace").mkdir()
    (root / "reports").mkdir()
    (root / "authorization.pdf").write_text("test authorization", encoding="utf-8")
    scope_path = root / "config" / "scope.yaml"
    scope_path.write_text(yaml.safe_dump(scope or _scope(), sort_keys=False), encoding="utf-8")
    settings = Settings(openai_api_key="test-key", planner_provider="openai", worker_provider="openai",
                        planner_model="gpt-test", worker_model="gpt-test",
                        scope_path=str(scope_path), database_path=str(root / "workspace" / "artex_memory.sqlite3"))
    return scope_path, settings


def test_status_reports_validated_scope_profile_targets_and_docker(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    app = create_app(settings, tmp_path, docker_probe=lambda: {"available": True, "version": "test", "error": None})

    with TestClient(app) as client:
        response = client.get("/api/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["configuration_valid"] is True
    assert payload["network_profile"] == "none"
    assert payload["targets"] == [{"type": "domain", "value": "*.example.test"}]
    assert payload["docker"]["available"] is True
    assert "openai_api_key" not in payload


def test_dashboard_serves_single_page_and_project_logo(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    logo_path = tmp_path / "docs" / "assets" / "logo.jpg"
    logo_path.parent.mkdir(parents=True)
    logo_path.write_bytes(b"test image bytes")
    with TestClient(create_app(settings, tmp_path)) as client:
        page = client.get("/")
        logo = client.get("/static/logo.jpg")
        mounted_logo = client.get("/assets/logo.jpg")
        script = client.get("/static/app.js")
    assert page.status_code == 200 and "Assets &amp; Findings" in page.text
    assert "Run control" in page.text and "Live Execution Feed" in page.text
    assert logo.status_code == 200 and logo.headers["content-type"] == "image/jpeg"
    assert mounted_logo.status_code == 200
    assert script.status_code == 200
    assert "brand-fallback" in page.text


def test_status_still_reports_docker_when_scope_is_missing(tmp_path: Path) -> None:
    settings = Settings(scope_path=str(tmp_path / "missing-scope.yaml"),
                        database_path=str(tmp_path / "missing.sqlite"))
    app = create_app(settings, tmp_path, docker_probe=lambda: {"available": False, "error": "not installed"})
    with TestClient(app) as client:
        response = client.get("/api/status")
    assert response.status_code == 200
    assert response.json()["configuration_valid"] is False
    assert response.json()["docker"]["available"] is False


def test_scope_get_and_put_validate_before_atomic_save(tmp_path: Path) -> None:
    scope_path, settings = _project(tmp_path)
    original_bytes = scope_path.read_bytes()
    app = create_app(settings, tmp_path, docker_probe=lambda: {"available": False})
    valid_scope = _scope()
    valid_scope["engagement"]["name"] = "updated safely"

    with TestClient(app) as client:
        current = client.get("/api/config/scope").json()
        assert current["scope"]["engagement"]["name"] == "api-test"
        assert current["validation"]["valid"] is True
        saved = client.put("/api/config/scope", json=valid_scope)
        assert saved.status_code == 200 and saved.json()["saved"] is True
        assert yaml.safe_load(scope_path.read_text(encoding="utf-8"))["engagement"]["name"] == "updated safely"

        invalid_scope = _scope()
        invalid_scope["sandbox_network"]["deny_host_network"] = False
        rejected = client.put("/api/config/scope", json=invalid_scope)
        assert rejected.status_code == 422
        assert yaml.safe_load(scope_path.read_text(encoding="utf-8"))["engagement"]["name"] == "updated safely"
        assert not list(scope_path.parent.glob(".*.tmp.yaml"))

    assert original_bytes != scope_path.read_bytes()


def test_scope_put_rejects_scoped_egress_private_target(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    invalid = _scope()
    invalid["targets"] = {"allowed": [{"type": "domain", "value": "169.254.169.254"}], "denied": []}
    invalid["sandbox_network"] = {"mode": "scoped_egress", "egress_allowlist": [],
                                  "deny_host_network": True}

    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.put("/api/config/scope", json=invalid)

    assert response.status_code == 422
    assert "private IPs" in response.json()["detail"]


def test_memory_summary_reads_graph_actions_and_verified_findings(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    with SQLiteStorage(settings.database_path) as storage:
        assets, history = AssetGraph(storage), ExplorationGraph(storage)
        asset_id = assets.upsert_node("host", "api.example.test")
        action = ActionLog(intent_id="intent-api", script_hash="sha", status=ActionStatus.SUCCESS,
                           stdout_truncated="confirmed response")
        history.add_action(action)
        finding = Finding(source_intent_id="intent-api", source_action_log_id=action.id,
                          asset_id=asset_id, finding_type="http_observation",
                          severity=FindingSeverity.LOW, confidence="certain",
                          status=FindingStatus.VERIFIED, data={"evidence": "confirmed response"})
        assets.add_finding(finding)

    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.get("/api/memory/summary")

    assert response.status_code == 200
    summary = response.json()
    assert summary["asset_count"] == 1
    assert summary["action_count"] == 1
    assert summary["finding_count"] == 1
    assert summary["actions"][0]["id"] == action.id
    assert summary["findings"][0]["source_action_log_id"] == action.id


def test_report_listing_and_download_are_limited_to_report_roots(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    (tmp_path / "reports" / "run.md").write_text("# report", encoding="utf-8")
    (tmp_path / "workspace" / "run.json").write_text('{"ok":true}', encoding="utf-8")
    (tmp_path / "secret.txt").write_text("not a report", encoding="utf-8")

    with TestClient(create_app(settings, tmp_path)) as client:
        listing = client.get("/api/reports").json()["reports"]
        assert {item["filename"] for item in listing} == {"run.md", "run.json"}
        assert client.get("/api/reports/run.md").text == "# report"
        assert client.get("/api/reports/secret.txt").status_code == 404
        assert client.get("/api/reports/%2E%2E%2Fsecret.txt").status_code in {400, 404}


def test_background_start_and_stop_are_cooperative_and_stream_logs(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    started = threading.Event()
    stop_observed = threading.Event()
    observed: dict[str, Any] = {}

    def blocking_run(_settings: Settings, *, stop_event: threading.Event, **kwargs: Any) -> int:
        observed.update(kwargs)
        started.set()
        stop_event.wait(timeout=3)
        stop_observed.set()
        return 0

    app = create_app(settings, tmp_path, run_func=blocking_run)
    with TestClient(app) as client:
        with client.websocket_connect("/ws/logs") as websocket:
            assert websocket.receive_json()["type"] == "connected"
            logging.getLogger("artex_lite.worker").info("Worker test event")
            worker_log = websocket.receive_json()
            assert "Worker test event" in worker_log["message"]
            response = client.post("/api/runs/start", json={"dry_run": True, "target": "api.example.test"})
            assert response.status_code == 202
            assert started.wait(timeout=1)
            client.post("/api/runs/stop")
            log = websocket.receive_json()
            assert log["type"] == "log" and "run" in log["message"].lower()
        deadline = time.time() + 2
        while time.time() < deadline and client.get("/api/status").json()["run"]["status"] not in {"stopped", "completed"}:
            time.sleep(0.01)
        assert stop_observed.is_set()
        assert client.get("/api/status").json()["run"]["status"] == "stopped"
    assert observed["target_filter"] == "api.example.test"


def test_background_failure_is_failed_even_when_stop_was_requested() -> None:
    started = threading.Event()

    def run(_settings: Settings, *, stop_event: threading.Event, **kwargs: Any) -> int:
        started.set()
        assert stop_event.wait(timeout=3)
        return 1

    controller = RunController(run)
    controller.start(Settings(), StartRunRequest(dry_run=True))
    assert started.wait(timeout=2)
    controller.stop()
    assert controller._thread is not None
    controller._thread.join(timeout=3)
    state = controller.snapshot()
    assert state["status"] == "failed" and state["exit_code"] == 1
    assert state["error"]


@pytest.mark.parametrize(("outcome", "status"), [(0, "completed"), (1, "failed"), ("exception", "failed")])
def test_web_run_exports_latest_memory_on_completion(tmp_path: Path, outcome, status: str) -> None:
    _, settings = _project(tmp_path)
    workspace = tmp_path / "workspace"
    (workspace / "live-report.md").write_text("stale", encoding="utf-8")
    (workspace / "live-report.json").write_text("{}", encoding="utf-8")

    def run(config: Settings, **kwargs: Any) -> int:
        with SQLiteStorage(config.database_path) as storage:
            AssetGraph(storage).upsert_node("host", "latest.example.test")
            storage.save_action_log(ActionLog(intent_id="latest", script_hash="hash", status=ActionStatus.ERROR))
        if outcome == "exception":
            raise RuntimeError("run failed")
        return outcome

    app = create_app(settings, tmp_path, run_func=run)
    with TestClient(app) as client:
        assert client.post("/api/runs/start", json={"dry_run": True}).status_code == 202
        thread = app.state.run_controller._thread
        assert thread is not None
        thread.join(timeout=5)
        state = client.get("/api/status").json()["run"]
        assert state["status"] == status
        report = client.get("/api/reports/live-report.json").json()
        assert report["summary"]["asset_count"] == 1
        assert report["summary"]["action_count"] == 1
        assert report["assets"]["nodes"][0]["value"] == "latest.example.test"
        assert "latest.example.test" in client.get("/api/reports/live-report.md").text
        assert {item["filename"] for item in client.get("/api/reports").json()["reports"]} == {
            "live-report.md", "live-report.json",
        }
    assert json.loads((workspace / "live-report.json").read_text(encoding="utf-8")) == report


def test_report_export_failure_is_visible_in_run_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _, settings = _project(tmp_path)

    def fail_export(*args, **kwargs):
        raise OSError("disk unavailable")

    monkeypatch.setattr("src.web.api.export_report", fail_export)
    app = create_app(settings, tmp_path, run_func=lambda *args, **kwargs: 0)
    with TestClient(app) as client:
        assert client.post("/api/runs/start", json={"dry_run": True}).status_code == 202
        thread = app.state.run_controller._thread
        assert thread is not None
        thread.join(timeout=5)
        state = client.get("/api/status").json()["run"]
    assert state["status"] == "failed" and state["exit_code"] != 0
    assert "disk unavailable" in state["error"]


@pytest.mark.parametrize("code", [0, 1])
def test_live_report_includes_persisted_run_metrics(tmp_path: Path, code: int) -> None:
    _, settings = _project(tmp_path)

    def run(_settings, *, metrics, **kwargs):
        metrics.start_cycle(1)
        invoke_with_usage(lambda _: SimpleNamespace(usage_metadata={"input_tokens": 12, "output_tokens": 4}),
                          "prompt", "planner", metrics)
        metrics.end_cycle()
        return code

    app = create_app(settings, tmp_path, run_func=run)
    with TestClient(app) as client:
        assert client.post("/api/runs/start", json={"dry_run": True}).status_code == 202
        thread = app.state.run_controller._thread
        assert thread is not None
        thread.join(timeout=5)
        state = client.get("/api/status").json()["run"]
        report = client.get("/api/reports/live-report.json").json()["run"]
        markdown = client.get("/api/reports/live-report.md").text
    assert report == state["metrics"]
    assert report["status"] == ("completed" if code == 0 else "failed")
    assert report["input_tokens"] == 12 and report["output_tokens"] == 4 and report["total_tokens"] == 16
    assert report["cycles"][0]["total_tokens"] == 16
    assert "Input tokens: 12" in markdown and "Total tokens: 16" in markdown
    with SQLiteStorage(settings.database_path) as storage:
        assert storage.latest_run_metrics() == report


def test_websocket_rejects_cross_origin_browser_connections(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    with TestClient(create_app(settings, tmp_path)) as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/logs", headers={"Origin": "https://attacker.example"}):
                pass


def test_start_rejects_out_of_scope_or_denied_target_and_missing_live_keys(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    no_keys = replace(settings, openai_api_key=None)
    with TestClient(create_app(no_keys, tmp_path)) as client:
        assert client.post("/api/runs/start", json={"dry_run": True, "target": "outside.example.net"}).status_code == 400
        assert client.post("/api/runs/start", json={"dry_run": True, "target": "private.example.test"}).status_code == 400
        assert client.post("/api/runs/start", json={"dry_run": False}).status_code == 422


def test_start_rejects_network_profile_widening(tmp_path: Path) -> None:
    scope = _scope()
    scope["sandbox_network"] = {"mode": "none", "egress_allowlist": [], "deny_host_network": True}
    _, settings = _project(tmp_path, scope)
    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.post("/api/runs/start", json={"dry_run": True, "network_profile": "internal_lab"})
    assert response.status_code == 422


@pytest.mark.parametrize("target", [
    "http://outside.example.net/path", "https://private.example.test/path",
    "ftp://api.example.test/file", "http://user:pass@api.example.test/",
    "http://api.example.test:99999/", "http://api.example.test:/", "http:///missing",
    "http://api.example.test@outside.example.net/", "api.example.test/path",
])
def test_start_rejects_invalid_or_unscoped_urls(tmp_path: Path, target: str) -> None:
    _, settings = _project(tmp_path)
    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.post("/api/runs/start", json={"dry_run": True, "target": target})
    assert response.status_code == 400


def test_start_forwards_objective_and_scoped_url(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    called = threading.Event()
    captured: dict[str, Any] = {}

    def run(_settings: Settings, **kwargs: Any) -> int:
        captured.update(kwargs)
        called.set()
        return 0

    with TestClient(create_app(settings, tmp_path, run_func=run)) as client:
        response = client.post("/api/runs/start", json={
            "dry_run": True, "target": "http://api.example.test:3000/rest/items", "task": "Review headers",
        })
        assert response.status_code == 202
        assert called.wait(timeout=2)
        assert client.post("/api/runs/start", json={"task": "x" * 1001}).status_code == 422
        assert client.get("/static/app.js").status_code == 200
    assert captured["target_filter"] == "api.example.test"
    assert captured["target_url"] == "http://api.example.test:3000/rest/items"
    assert captured["task"] == "Review headers"


def test_default_objective_and_environment_model_configuration(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    env = tmp_path / ".env"
    env.write_text("LLM_PROVIDER=google_genai\nPLANNER_MODEL=gemini-3.8-flash\n"
                   "WORKER_MODEL=gemini-3.8-flash\n", encoding="utf-8")
    configured = Settings.from_env(env, environ={})
    assert configured.planner_model == configured.worker_model == "gemini-3.8-flash"
    called = threading.Event()
    captured: dict[str, Any] = {}

    def run(_settings: Settings, **kwargs: Any) -> int:
        captured.update(kwargs)
        called.set()
        return 0

    with TestClient(create_app(settings, tmp_path, run_func=run)) as client:
        assert client.post("/api/runs/start", json={"dry_run": True, "task": "  "}).status_code == 202
        assert called.wait(timeout=2)
    assert captured["task"] == "Perform a bounded, non-destructive assessment of the authorized targets."


def test_planner_receives_objective_as_context_with_authoritative_scope(tmp_path: Path) -> None:
    from src.agents.planner import Planner

    _, settings = _project(tmp_path)
    prompts: list[str] = []
    with SQLiteStorage(settings.database_path) as storage:
        assets, history = AssetGraph(storage), ExplorationGraph(storage)
        assets.upsert_node("seed_target", "api.example.test")

        def model(prompt: str) -> dict[str, Any]:
            prompts.append(prompt)
            return {"intents": []}

        planner = Planner(model, assets, history, _scope(), initial_objective="Review headers",
                          target_url="http://api.example.test:3000/rest")
        assert planner.plan() == []
    assert '"initial_objective": "Review headers"' in prompts[0]
    assert '"requested_url": "http://api.example.test:3000/rest"' in prompts[0]
    assert '"denied"' in prompts[0] and "cannot override scope" in prompts[0]

