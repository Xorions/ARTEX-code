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
from dotenv import dotenv_values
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


class LLMStatusError(RuntimeError):
    """Fake provider exception carrying an HTTP status code."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class RecordingModel:
    """Fake chat model that records prompts, usage, and optionally fails."""

    def __init__(self, *, response: Any = None, error: BaseException | None = None,
                 delay: float = 0.0) -> None:
        self.response = response
        self.error = error
        self.delay = delay
        self.prompts: list[str] = []

    def invoke(self, prompt: str) -> Any:
        self.prompts.append(prompt)
        if self.delay:
            time.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.response


def _llm_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "planner": {
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-test",
            "api_key": "",
        },
        "worker": {
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-test",
            "api_key": "",
        },
        "planner_max_tokens": 4096,
        "planner_timeout_seconds": 120,
    }
    payload.update(overrides)
    return payload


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
    assert "LLM Settings" in page.text and "Planner LLM" in page.text and "Worker LLM" in page.text
    assert 'id="llm-planner-api-key"' in page.text and 'id="llm-worker-test"' in page.text
    assert logo.status_code == 200 and logo.headers["content-type"] == "image/jpeg"
    assert mounted_logo.status_code == 200
    assert script.status_code == 200
    assert "brand-fallback" in page.text
    assert "providerPresets" in script.text and "/api/llm/test" in script.text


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
        egress = client.post("/api/runs/start", json={"dry_run": True, "network_profile": "scoped_egress"})
    assert response.status_code == 422
    assert egress.status_code == 422


def test_start_accepts_scoped_egress_scope_for_proxy_runtime(tmp_path: Path) -> None:
    scope = _scope()
    scope["targets"] = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    scope["sandbox_network"] = {
        "mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True,
    }
    _, settings = _project(tmp_path, scope)
    called = threading.Event()
    captured: dict[str, Any] = {}

    def run(_settings: Settings, **kwargs: Any) -> int:
        captured.update(kwargs)
        called.set()
        return 0

    with TestClient(create_app(settings, tmp_path, run_func=run)) as client:
        response = client.post("/api/runs/start", json={"dry_run": True})
        assert called.wait(timeout=2)
    assert response.status_code == 202
    assert captured["network_profile"] is None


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


def test_llm_config_get_masks_keys_and_reports_active_settings(tmp_path: Path) -> None:
    _project(tmp_path)
    env_path = tmp_path / ".env"
    env_path.write_text(
        "PLANNER_PROVIDER=openrouter\n"
        "PLANNER_BASE_URL=https://openrouter.ai/api/v1\n"
        "PLANNER_MODEL=openai/gpt-4o-mini\n"
        "PLANNER_API_KEY=sk-or-secret-1234\n"
        "WORKER_PROVIDER=ollama\n"
        "WORKER_MODEL=qwen2.5-coder:7b\n"
        "WORKER_BASE_URL=http://localhost:11434/v1\n"
        "PLANNER_MAX_TOKENS=8192\n"
        "PLANNER_TIMEOUT_SECONDS=45\n",
        encoding="utf-8",
    )
    settings = Settings.from_env(env_path, environ={})

    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.get("/api/llm/config")

    assert response.status_code == 200
    payload = response.json()
    assert payload["planner"]["provider"] == "openrouter"
    assert payload["planner"]["base_url"] == "https://openrouter.ai/api/v1"
    assert payload["planner"]["model"] == "openai/gpt-4o-mini"
    assert payload["planner"]["api_key"] == "********1234"
    assert payload["planner"]["api_key_configured"] is True
    assert payload["worker"]["provider"] == "ollama"
    assert payload["worker"]["base_url"] == "http://localhost:11434/v1"
    assert payload["worker"]["api_key"] is None
    assert payload["worker"]["api_key_configured"] is False
    assert payload["planner_max_tokens"] == 8192
    assert payload["planner_timeout_seconds"] == 45
    assert "sk-or-secret-1234" not in response.text


def test_llm_config_post_updates_env_and_preserves_comments_and_existing_keys(tmp_path: Path) -> None:
    _project(tmp_path)
    env_path = tmp_path / ".env"
    original = (
        "# Keep this comment\n"
        "CUSTOM_FLAG=keep-me\n"
        "PLANNER_PROVIDER=openai\n"
        "PLANNER_MODEL=old-planner\n"
        "PLANNER_API_KEY=old-planner-key-1111\n"
        "WORKER_PROVIDER=openai\n"
        "WORKER_MODEL=old-worker\n"
        "WORKER_API_KEY=old-worker-key-2222\n"
        "# trailing comment\n"
    )
    env_path.write_text(original, encoding="utf-8")
    settings = Settings.from_env(env_path, environ={})
    payload = _llm_payload(
        planner={"provider": "openrouter", "base_url": "https://openrouter.ai/api/v1",
                 "model": "openai/gpt-4o-mini", "api_key": ""},
        worker={"provider": "anthropic", "base_url": "https://api.anthropic.com",
                "model": "claude-test", "api_key": "********2222"},
        planner_max_tokens=2048,
        planner_timeout_seconds=30,
    )

    with TestClient(create_app(settings, tmp_path)) as client:
        saved = client.post("/api/llm/config", json=payload)
        current = client.get("/api/llm/config")
        status = client.get("/api/status")

    assert saved.status_code == 200
    assert saved.json()["saved"] is True
    assert saved.json()["planner"]["api_key"] == "********1111"
    assert saved.json()["worker"]["api_key"] == "********2222"
    assert "old-planner-key-1111" not in saved.text and "old-worker-key-2222" not in saved.text
    assert saved.json()["planner_max_tokens"] == 2048
    assert saved.json()["planner_timeout_seconds"] == 30
    assert current.json()["planner"]["provider"] == "openrouter"
    assert current.json()["worker"]["model"] == "claude-test"
    assert status.json()["models"]["planner_provider"] == "openrouter"
    assert status.json()["models"]["worker_provider"] == "anthropic"

    text = env_path.read_text(encoding="utf-8")
    assert text.startswith("# Keep this comment\nCUSTOM_FLAG=keep-me\n")
    assert "# trailing comment\n" in text
    assert "PLANNER_API_KEY=old-planner-key-1111" in text
    assert "WORKER_API_KEY=old-worker-key-2222" in text
    values = dotenv_values(env_path)
    assert values["CUSTOM_FLAG"] == "keep-me"
    assert values["PLANNER_PROVIDER"] == "openrouter"
    assert values["PLANNER_BASE_URL"] == "https://openrouter.ai/api/v1"
    assert values["PLANNER_MODEL"] == "openai/gpt-4o-mini"
    assert values["PLANNER_API_KEY"] == "old-planner-key-1111"
    assert values["WORKER_PROVIDER"] == "anthropic"
    assert values["WORKER_BASE_URL"] == "https://api.anthropic.com"
    assert values["WORKER_MODEL"] == "claude-test"
    assert values["WORKER_API_KEY"] == "old-worker-key-2222"
    assert values["PLANNER_MAX_TOKENS"] == "2048"
    assert values["PLANNER_TIMEOUT_SECONDS"] == "30"

    updated_payload = _llm_payload(
        planner={"provider": "openrouter", "base_url": "https://openrouter.ai/api/v1",
                 "model": "openai/gpt-4o-mini", "api_key": "sk-or-new-secret-9999"},
        worker={"provider": "anthropic", "base_url": "https://api.anthropic.com",
                "model": "claude-test", "api_key": ""},
        planner_max_tokens=1024,
        planner_timeout_seconds=15,
    )
    with TestClient(create_app(settings, tmp_path)) as client:
        second = client.post("/api/llm/config", json=updated_payload)
        after = client.get("/api/llm/config")
    assert second.status_code == 200
    assert second.json()["planner"]["api_key"] == "********9999"
    assert second.json()["worker"]["api_key"] == "********2222"
    assert "sk-or-new-secret-9999" not in after.text
    values = dotenv_values(env_path)
    assert values["PLANNER_API_KEY"] == "sk-or-new-secret-9999"
    assert values["WORKER_API_KEY"] == "old-worker-key-2222"


def test_llm_config_post_creates_env_file_when_missing(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    env_path = tmp_path / ".env"
    assert not env_path.exists()
    payload = _llm_payload(
        planner={"provider": "openai", "base_url": "", "model": "gpt-test",
                 "api_key": "sk-created-key-7777"},
        worker={"provider": "ollama", "base_url": "http://localhost:11434/v1",
                "model": "qwen2.5-coder:7b", "api_key": ""},
    )
    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.post("/api/llm/config", json=payload)
    assert response.status_code == 200
    values = dotenv_values(env_path)
    assert values["PLANNER_PROVIDER"] == "openai"
    assert values["PLANNER_API_KEY"] == "sk-created-key-7777"
    assert values["WORKER_PROVIDER"] == "ollama"
    assert values["WORKER_BASE_URL"] == "http://localhost:11434/v1"
    assert "WORKER_API_KEY" not in values


@pytest.mark.parametrize(("field", "value"), [
    ("planner_max_tokens", 255),
    ("planner_max_tokens", 32769),
    ("planner_timeout_seconds", 4),
    ("planner_timeout_seconds", 3601),
])
def test_llm_config_post_rejects_out_of_bounds_planner_limits(
    tmp_path: Path, field: str, value: int
) -> None:
    _project(tmp_path)
    env_path = tmp_path / ".env"
    original = "# untouched\nPLANNER_PROVIDER=openai\nOPENAI_API_KEY=orig-key\n"
    env_path.write_text(original, encoding="utf-8")
    settings = Settings.from_env(env_path, environ={})
    payload = _llm_payload()
    payload[field] = value

    with TestClient(create_app(settings, tmp_path)) as client:
        response = client.post("/api/llm/config", json=payload)
        current = client.get("/api/llm/config")

    assert response.status_code == 422
    assert env_path.read_text(encoding="utf-8") == original
    assert current.json()["planner_max_tokens"] == 4096
    assert current.json()["planner_timeout_seconds"] == 120


def test_llm_config_post_rejects_invalid_provider_and_base_url(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    payload = _llm_payload()
    payload["planner"]["provider"] = "unknown_provider"
    with TestClient(create_app(settings, tmp_path)) as client:
        bad_provider = client.post("/api/llm/config", json=payload)
    assert bad_provider.status_code == 422

    payload = _llm_payload()
    payload["worker"]["base_url"] = "ftp://invalid.example.test"
    with TestClient(create_app(settings, tmp_path)) as client:
        bad_url = client.post("/api/llm/config", json=payload)
    assert bad_url.status_code == 422
    assert not (tmp_path / ".env").exists()


def test_llm_test_endpoint_uses_form_config_and_falls_back_to_saved_key(tmp_path: Path) -> None:
    _project(tmp_path)
    env_path = tmp_path / ".env"
    env_path.write_text(
        "PLANNER_PROVIDER=openrouter\n"
        "PLANNER_MODEL=saved-planner-model\n"
        "PLANNER_API_KEY=saved-planner-key-1234\n"
        "WORKER_PROVIDER=ollama\n"
        "WORKER_MODEL=qwen2.5-coder:7b\n",
        encoding="utf-8",
    )
    settings = Settings.from_env(env_path, environ={})
    captured: dict[str, Any] = {}
    model = RecordingModel(response=SimpleNamespace(
        content="OK", usage_metadata={"input_tokens": 7, "output_tokens": 2}))

    def factory(factory_settings: Settings, role: str) -> RecordingModel:
        captured["settings"] = factory_settings
        captured["role"] = role
        return model

    base_request = {
        "role": "planner",
        "provider": "openrouter",
        "base_url": "https://proxy.example.test/v1",
        "model": "openai/gpt-4o-mini",
        "api_key": "",
    }
    with TestClient(create_app(settings, tmp_path, llm_factory=factory)) as client:
        fallback_blank = client.post("/api/llm/test", json=base_request)
        assert captured["role"] == "planner"
        assert captured["settings"].planner_provider == "openrouter"
        assert captured["settings"].planner_model == "openai/gpt-4o-mini"
        assert captured["settings"].planner_base_url == "https://proxy.example.test/v1"
        assert captured["settings"].planner_api_key == "saved-planner-key-1234"
        assert model.prompts == ["Reply with OK"]

        fallback_masked = client.post("/api/llm/test", json={**base_request, "api_key": "********1234"})
        assert captured["settings"].planner_api_key == "saved-planner-key-1234"

        new_key = client.post("/api/llm/test", json={**base_request, "api_key": "fresh-key-5678"})
        assert captured["settings"].planner_api_key == "fresh-key-5678"

        worker = client.post("/api/llm/test", json={
            "role": "worker", "provider": "ollama", "base_url": "",
            "model": "qwen2.5-coder:7b", "api_key": "",
        })

    for response in (fallback_blank, fallback_masked, new_key, worker):
        assert response.status_code == 200
        body = response.json()
        assert body["ok"] is True
        assert body["error"] is None
        assert body["response_preview"] == "OK"
        assert body["usage"] == {"input_tokens": 7, "output_tokens": 2, "total_tokens": 9}
        assert isinstance(body["latency_ms"], int) and body["latency_ms"] >= 0
    assert fallback_blank.json()["provider"] == "openrouter"
    assert fallback_blank.json()["model"] == "openai/gpt-4o-mini"
    assert worker.json()["role"] == "worker"
    assert worker.json()["provider"] == "ollama"
    assert captured["role"] == "worker"
    assert captured["settings"].worker_base_url is None
    assert captured["settings"].worker_api_key == "ollama"


def test_llm_test_falls_back_to_key_saved_in_dotenv_file(tmp_path: Path) -> None:
    _, base_settings = _project(tmp_path)
    settings = replace(base_settings, openai_api_key=None)
    (tmp_path / ".env").write_text(
        "PLANNER_PROVIDER=openai\nPLANNER_API_KEY=dotenv-planner-key-4321\n",
        encoding="utf-8",
    )
    captured: dict[str, Any] = {}

    def factory(factory_settings: Settings, role: str) -> RecordingModel:
        captured["settings"] = factory_settings
        captured["role"] = role
        return RecordingModel(response=SimpleNamespace(content="OK"))

    app = create_app(settings, tmp_path, llm_factory=factory)
    with TestClient(app) as client:
        response = client.post("/api/llm/test", json={
            "role": "planner", "provider": "openai", "base_url": "",
            "model": "gpt-test", "api_key": "",
        })
    assert response.status_code == 200 and response.json()["ok"] is True
    assert captured["settings"].planner_api_key == "dotenv-planner-key-4321"


def test_llm_test_endpoint_requires_key_for_non_ollama_providers(tmp_path: Path) -> None:
    settings = Settings(worker_provider="anthropic", worker_model="claude-test",
                        planner_provider="openai", planner_model="gpt-test")
    app = create_app(settings, tmp_path, llm_factory=pytest.fail)
    with TestClient(app) as client:
        response = client.post("/api/llm/test", json={
            "role": "worker", "provider": "anthropic", "base_url": "",
            "model": "claude-test", "api_key": "",
        })
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is False
    assert "API key" in body["error"]
    assert body["latency_ms"] == 0


@pytest.mark.parametrize(("provider", "error", "expected"), [
    ("openai", LLMStatusError("Error code: 401 - Incorrect API key provided", 401),
     "Authentication failed"),
    ("openrouter", LLMStatusError("Error code: 404 - The model does not exist", 404),
     "was not found"),
    ("ollama", ConnectionError("Connection refused"), "Ollama"),
])
def test_llm_test_endpoint_returns_clear_errors_without_crashing(
    tmp_path: Path, provider: str, error: BaseException, expected: str
) -> None:
    _, settings = _project(tmp_path)
    model = RecordingModel(error=error)
    app = create_app(settings, tmp_path, llm_factory=lambda _settings, _role: model)
    with TestClient(app) as client:
        response = client.post("/api/llm/test", json={
            "role": "worker", "provider": provider,
            "base_url": "http://localhost:11434/v1" if provider == "ollama" else "",
            "model": "missing-model", "api_key": "test-key",
        })
        alive = client.get("/api/status")
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is False
    assert body["error"] and expected.lower() in body["error"].lower()
    assert body["response_preview"] == "" and body["usage"] is None
    assert body["role"] == "worker" and body["provider"] == provider
    assert isinstance(body["latency_ms"], int) and body["latency_ms"] >= 0
    assert alive.status_code == 200


def test_llm_test_endpoint_enforces_strict_timeout(tmp_path: Path) -> None:
    _, settings = _project(tmp_path)
    slow_model = RecordingModel(response=SimpleNamespace(content="too late"), delay=0.6)
    app = create_app(settings, tmp_path, llm_factory=lambda _settings, _role: slow_model)
    started = time.perf_counter()
    with TestClient(app) as client:
        response = client.post("/api/llm/test", json={
            "role": "worker", "provider": "openai", "base_url": "",
            "model": "slow-model", "api_key": "test-key", "timeout_seconds": 0.05,
        })
    elapsed = time.perf_counter() - started
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is False
    assert "timed out" in body["error"].lower()
    assert elapsed < 0.5

