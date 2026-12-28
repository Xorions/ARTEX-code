"""Startup, seed-node, and dry-run tests for the CLI entry point."""

from datetime import date, timedelta
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from config.settings import Settings, SettingsError
from src.agents.state import ActionLog, ActionStatus, Intent, IntentStatus
from src.agents.worker import WorkerResult
from src.main import create_chat_model, initialize_project, main, run_application, seed_asset_graph_from_scope
from src.memory.asset_graph import AssetGraph
from src.memory.storage import SQLiteStorage


@pytest.mark.parametrize("base_url", [None, "", "  ", "https://gateway.example.test/v1"])
def test_openai_model_uses_optional_base_url(monkeypatch: pytest.MonkeyPatch, base_url: str | None) -> None:
    import sys
    from types import SimpleNamespace

    if base_url is None:
        monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    else:
        monkeypatch.setenv("OPENAI_BASE_URL", base_url)
    observed: dict[str, Any] = {}

    def chat_openai(**kwargs):
        observed.update(kwargs)
        return "model"

    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=chat_openai))
    settings = Settings.from_env(env_file=None, environ={
        "OPENAI_API_KEY": "test-key", "PLANNER_PROVIDER": "openai", "PLANNER_MODEL": "test-model",
        **({"OPENAI_BASE_URL": base_url} if base_url is not None else {}),
    })
    assert create_chat_model(settings, "planner") == "model"
    assert observed == {"model": "test-model", "api_key": "test-key", "temperature": 0,
                        "max_tokens": 4096, "timeout": 120,
                        **({"base_url": base_url.strip()} if base_url and base_url.strip() else {})}


def test_openai_base_url_from_dotenv_reaches_model(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import sys
    from types import SimpleNamespace

    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=test-key\nOPENAI_BASE_URL=https://gateway.example.test/v1\n"
                        "PLANNER_PROVIDER=openai\nPLANNER_MODEL=test-model\n", encoding="utf-8")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    settings = Settings.from_env(env_file, environ={})
    observed: dict[str, Any] = {}
    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=lambda **kwargs: observed.update(kwargs)))
    create_chat_model(settings, "planner")
    assert observed["base_url"] == "https://gateway.example.test/v1"
    assert Settings.from_env(env_file, environ={"OPENAI_BASE_URL": "https://override.example.test/v1"}).openai_base_url == "https://override.example.test/v1"


def test_role_specific_llm_settings_override_global_and_fall_back() -> None:
    global_only = Settings.from_env(env_file=None, environ={
        "LLM_PROVIDER": "openai", "LLM_MODEL": "global-model",
        "OPENAI_API_KEY": "global-key", "OPENAI_BASE_URL": "https://global.example.test/v1",
    })
    assert global_only.model_config("planner") == ("openai", "global-model", "global-key")
    assert global_only.model_config("worker") == ("openai", "global-model", "global-key")
    assert global_only.base_url_for("planner") == "https://global.example.test/v1"
    assert global_only.base_url_for("worker") == "https://global.example.test/v1"

    hybrid = Settings.from_env(env_file=None, environ={
        "LLM_PROVIDER": "openai", "LLM_MODEL": "qwen2.5-coder:7b",
        "OPENAI_API_KEY": "global-key", "OPENAI_BASE_URL": "http://localhost:11434/v1",
        "PLANNER_PROVIDER": "openai", "PLANNER_MODEL": "planner-model",
        "PLANNER_BASE_URL": "https://planner.example.test/v1", "PLANNER_API_KEY": "planner-key",
        "WORKER_MODEL": "qwen2.5-coder:7b",
    })
    assert hybrid.model_config("planner") == ("openai", "planner-model", "planner-key")
    assert hybrid.base_url_for("planner") == "https://planner.example.test/v1"
    assert hybrid.model_config("worker") == ("openai", "qwen2.5-coder:7b", "global-key")
    assert hybrid.base_url_for("worker") == "http://localhost:11434/v1"
    assert "planner-key" not in repr(hybrid)

    role_keys_only = Settings.from_env(env_file=None, environ={
        "PLANNER_MODEL": "planner-model", "PLANNER_BASE_URL": "https://planner.example.test/v1",
        "PLANNER_API_KEY": "planner-key",
        "WORKER_MODEL": "worker-model", "WORKER_BASE_URL": "http://worker.example.test/v1",
        "WORKER_API_KEY": "worker-key",
    })
    assert role_keys_only.model_config("planner") == ("openai", "planner-model", "planner-key")
    assert role_keys_only.model_config("worker") == ("openai", "worker-model", "worker-key")
    assert role_keys_only.base_url_for("worker") == "http://worker.example.test/v1"

    mixed_providers = Settings.from_env(env_file=None, environ={
        "LLM_PROVIDER": "openai", "LLM_MODEL": "qwen2.5-coder:7b",
        "OPENAI_API_KEY": "local-key", "OPENAI_BASE_URL": "http://localhost:11434/v1",
        "PLANNER_PROVIDER": "google_genai", "PLANNER_MODEL": "gemini-3.8-flash",
        "GOOGLE_API_KEY": "google-key",
    })
    assert mixed_providers.model_config("planner") == (
        "google_genai", "gemini-3.8-flash", "google-key")
    assert mixed_providers.model_config("worker") == ("openai", "qwen2.5-coder:7b", "local-key")


def test_hybrid_create_chat_model_uses_role_base_url_and_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    from types import SimpleNamespace

    observed: list[dict[str, Any]] = []

    def chat_openai(**kwargs):
        observed.append(kwargs)
        return "model"

    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=chat_openai))
    settings = Settings.from_env(env_file=None, environ={
        "LLM_PROVIDER": "openai", "LLM_MODEL": "fallback-model",
        "OPENAI_API_KEY": "fallback-key", "OPENAI_BASE_URL": "http://localhost:11434/v1",
        "PLANNER_MODEL": "planner-model", "PLANNER_BASE_URL": "https://planner.example.test/v1",
        "PLANNER_API_KEY": "planner-key", "WORKER_MODEL": "qwen2.5-coder:7b",
    })
    assert create_chat_model(settings, "planner") == "model"
    assert create_chat_model(settings, "worker") == "model"
    assert observed == [
        {"model": "planner-model", "api_key": "planner-key",
         "base_url": "https://planner.example.test/v1", "temperature": 0,
         "max_tokens": 4096, "timeout": 120},
        {"model": "qwen2.5-coder:7b", "api_key": "fallback-key",
         "base_url": "http://localhost:11434/v1", "temperature": 0},
    ]


def test_planner_limits_are_configurable_and_bounded() -> None:
    settings = Settings.from_env(env_file=None, environ={
        "PLANNER_MAX_TOKENS": "8192", "PLANNER_TIMEOUT_SECONDS": "45",
    })
    assert settings.planner_max_tokens == 8192
    assert settings.planner_timeout_seconds == 45
    with pytest.raises(SettingsError, match="PLANNER_MAX_TOKENS"):
        Settings.from_env(env_file=None, environ={"PLANNER_MAX_TOKENS": "999999"})
    with pytest.raises(SettingsError, match="PLANNER_TIMEOUT_SECONDS"):
        Settings.from_env(env_file=None, environ={"PLANNER_TIMEOUT_SECONDS": "0"})
    with pytest.raises(SettingsError, match="PLANNER_MAX_TOKENS"):
        Settings.from_env(env_file=None, environ={"PLANNER_MAX_TOKENS": "many"})


def test_planner_limits_reach_anthropic_and_google_models(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    from types import SimpleNamespace

    observed: dict[str, dict[str, Any]] = {}

    def chat_anthropic(**kwargs):
        observed["anthropic"] = kwargs
        return "anthropic-model"

    def chat_google(**kwargs):
        observed["google"] = kwargs
        return "google-model"

    monkeypatch.setitem(sys.modules, "langchain_anthropic", SimpleNamespace(ChatAnthropic=chat_anthropic))
    monkeypatch.setitem(sys.modules, "langchain_google_genai",
                        SimpleNamespace(ChatGoogleGenerativeAI=chat_google))
    anthropic_settings = Settings.from_env(env_file=None, environ={
        "PLANNER_PROVIDER": "anthropic", "PLANNER_MODEL": "claude-test",
        "ANTHROPIC_API_KEY": "anthropic-key",
        "PLANNER_MAX_TOKENS": "512", "PLANNER_TIMEOUT_SECONDS": "30",
    })
    assert create_chat_model(anthropic_settings, "planner") == "anthropic-model"
    assert observed["anthropic"] == {
        "model": "claude-test", "api_key": "anthropic-key", "temperature": 0,
        "max_tokens": 512, "timeout": 30,
    }
    google_settings = Settings.from_env(env_file=None, environ={
        "PLANNER_PROVIDER": "google_genai", "PLANNER_MODEL": "gemini-test",
        "GOOGLE_API_KEY": "google-key",
        "PLANNER_MAX_TOKENS": "512", "PLANNER_TIMEOUT_SECONDS": "30",
    })
    assert create_chat_model(google_settings, "planner") == "google-model"
    assert observed["google"] == {
        "model": "gemini-test", "google_api_key": "google-key", "temperature": 0,
        "max_output_tokens": 512, "timeout": 30,
    }


def test_worker_model_does_not_receive_planner_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace

    observed: dict[str, Any] = {}
    monkeypatch.setitem(sys.modules, "langchain_openai",
                        SimpleNamespace(ChatOpenAI=lambda **kwargs: observed.update(kwargs) or "model"))
    settings = Settings.from_env(env_file=None, environ={
        "WORKER_PROVIDER": "openai", "WORKER_MODEL": "worker-model",
        "OPENAI_API_KEY": "test-key", "PLANNER_MAX_TOKENS": "512", "PLANNER_TIMEOUT_SECONDS": "30",
    })
    assert create_chat_model(settings, "worker") == "model"
    assert observed == {"model": "worker-model", "api_key": "test-key", "temperature": 0}


def test_openrouter_and_ollama_use_openai_compatible_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    from types import SimpleNamespace

    observed: list[dict[str, Any]] = []

    def chat_openai(**kwargs):
        observed.append(kwargs)
        return "model"

    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=chat_openai))
    settings = Settings.from_env(env_file=None, environ={
        "PLANNER_PROVIDER": "openrouter", "PLANNER_MODEL": "openai/gpt-4o-mini",
        "OPENROUTER_API_KEY": "openrouter-key",
        "PLANNER_MAX_TOKENS": "1024", "PLANNER_TIMEOUT_SECONDS": "30",
        "WORKER_PROVIDER": "ollama", "WORKER_MODEL": "qwen2.5-coder:7b",
    })
    assert settings.model_config("planner") == (
        "openrouter", "openai/gpt-4o-mini", "openrouter-key")
    assert settings.model_config("worker") == (
        "ollama", "qwen2.5-coder:7b", "ollama")
    assert create_chat_model(settings, "planner") == "model"
    assert create_chat_model(settings, "worker") == "model"
    assert observed == [
        {"model": "openai/gpt-4o-mini", "api_key": "openrouter-key", "temperature": 0,
         "max_tokens": 1024, "timeout": 30, "base_url": "https://openrouter.ai/api/v1"},
        {"model": "qwen2.5-coder:7b", "api_key": "ollama", "temperature": 0,
         "base_url": "http://localhost:11434/v1"},
    ]

    custom_observed: list[dict[str, Any]] = []
    monkeypatch.setitem(sys.modules, "langchain_openai",
                        SimpleNamespace(ChatOpenAI=lambda **kwargs: custom_observed.append(kwargs) or "model"))
    custom = Settings.from_env(env_file=None, environ={
        "PLANNER_PROVIDER": "openrouter", "PLANNER_MODEL": "openai/gpt-4o-mini",
        "PLANNER_API_KEY": "role-key", "PLANNER_BASE_URL": "https://proxy.example.test/v1",
        "WORKER_PROVIDER": "ollama", "WORKER_MODEL": "qwen2.5-coder:7b",
        "WORKER_API_KEY": "ollama-role-key", "WORKER_BASE_URL": "http://ollama.example.test:11434/v1",
    })
    create_chat_model(custom, "planner")
    create_chat_model(custom, "worker")
    assert custom_observed[0]["base_url"] == "https://proxy.example.test/v1"
    assert custom_observed[0]["api_key"] == "role-key"
    assert custom_observed[1]["base_url"] == "http://ollama.example.test:11434/v1"
    assert custom_observed[1]["api_key"] == "ollama-role-key"


def test_native_provider_base_urls_are_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace

    observed: dict[str, dict[str, Any]] = {}

    def chat_anthropic(**kwargs):
        observed["anthropic"] = kwargs
        return "anthropic-model"

    def chat_google(**kwargs):
        observed["google"] = kwargs
        return "google-model"

    monkeypatch.setitem(sys.modules, "langchain_anthropic", SimpleNamespace(ChatAnthropic=chat_anthropic))
    monkeypatch.setitem(sys.modules, "langchain_google_genai",
                        SimpleNamespace(ChatGoogleGenerativeAI=chat_google))
    anthropic_settings = Settings.from_env(env_file=None, environ={
        "PLANNER_PROVIDER": "anthropic", "PLANNER_MODEL": "claude-test",
        "PLANNER_API_KEY": "anthropic-key", "PLANNER_BASE_URL": "https://anthropic.example.test",
    })
    google_settings = Settings.from_env(env_file=None, environ={
        "WORKER_PROVIDER": "google_genai", "WORKER_MODEL": "gemini-test",
        "WORKER_API_KEY": "google-key", "WORKER_BASE_URL": "https://google.example.test/",
    })
    assert create_chat_model(anthropic_settings, "planner") == "anthropic-model"
    assert create_chat_model(google_settings, "worker") == "google-model"
    assert observed["anthropic"]["base_url"] == "https://anthropic.example.test"
    assert observed["google"]["client_options"] == {"api_endpoint": "google.example.test"}


def test_env_example_documents_hybrid_role_overrides() -> None:
    content = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    for name in ("LLM_MODEL", "PLANNER_BASE_URL", "PLANNER_API_KEY",
                 "PLANNER_MAX_TOKENS", "PLANNER_TIMEOUT_SECONDS",
                 "WORKER_BASE_URL", "WORKER_API_KEY", "WORKER_MODEL",
                 "OPENROUTER_API_KEY"):
        assert name in content


def _scope(today: date | None = None) -> dict[str, Any]:
    today = today or date.today()
    return {
        "version": 1,
        "engagement": {
            "name": "unit-test",
            "authorized_by": "test-authority",
            "authorization_ref": "authorization.pdf",
            "start_date": (today - timedelta(days=1)).isoformat(),
            "end_date": (today + timedelta(days=2)).isoformat(),
        },
        "targets": {
            "allowed": [
                {"type": "domain", "value": "*.example.test"},
                {"type": "cidr", "value": "192.0.2.0/24"},
            ],
            "denied": [{"type": "domain", "value": "admin.example.test"}],
        },
        "actions": {"allowed": ["recon", "scan", "fuzz", "enum", "verify", "exploit_check"],
                    "denied": ["exploit_execute", "dos"]},
        "http_policy": {"allowed_methods": ["GET", "HEAD", "OPTIONS"],
                        "follow_redirects": True, "max_redirects": 2},
        "rate_limits": {"requests_per_second": 3, "max_concurrent_connections": 5},
        "sandbox_network": {"egress_allowlist": [], "deny_host_network": True},
        "escalation": {"on_circuit_breaker_trip": "pause_and_notify", "notify_channel": "unit"},
    }


def _write_valid_scope(root: Path, scope: dict[str, Any] | None = None) -> Path:
    """Create a config folder and authorization reference for a valid fixture."""
    config_dir = root / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    (root / "authorization.pdf").write_bytes(b"test authorization reference")
    path = config_dir / "scope.yaml"
    (path.parent / "scope.yaml").write_text(yaml.safe_dump(scope or _scope()), encoding="utf-8")
    return path


def _settings(scope_path: Path, database_path: Path) -> Settings:
    """Create settings that point all persistent files into a test directory."""
    return Settings(scope_path=str(scope_path), database_path=str(database_path),
                    max_iterations=2, max_output_chars=2_000)


@pytest.mark.parametrize("case", ["expired", "missing_authorization", "host_network_allowed"])
def test_startup_fails_closed_before_storage_for_invalid_scope(
    tmp_path: Path, case: str
) -> None:
    scope = _scope()
    if case == "expired":
        scope["engagement"]["end_date"] = (date.today() - timedelta(days=1)).isoformat()
    elif case == "missing_authorization":
        scope["engagement"]["authorization_ref"] = "does-not-exist.pdf"
    else:
        scope["sandbox_network"]["deny_host_network"] = False
    scope_path = _write_valid_scope(tmp_path, scope)
    storage_factory = pytest.fail
    result = run_application(
        _settings(scope_path, tmp_path / "should-not-exist.sqlite"),
        dry_run=True,
        storage_factory=storage_factory,
    )
    assert result == 2
    assert not (tmp_path / "should-not-exist.sqlite").exists()


def test_startup_fails_closed_when_scope_file_is_missing(tmp_path: Path) -> None:
    result = run_application(_settings(tmp_path / "missing.yaml", tmp_path / "memory.sqlite"), dry_run=True,
                             storage_factory=pytest.fail)
    assert result == 2
    assert not (tmp_path / "memory.sqlite").exists()


def test_dry_run_accepts_scoped_egress_scope_for_verified_proxy_runtime(tmp_path: Path) -> None:
    scope = _scope()
    scope["targets"] = {"allowed": [{"type": "domain", "value": "api.example.com"}], "denied": []}
    scope["sandbox_network"] = {
        "mode": "scoped_egress", "egress_allowlist": [], "deny_host_network": True,
    }
    scope_path = _write_valid_scope(tmp_path, scope)
    database_path = tmp_path / "egress-dry-run.sqlite"
    assert run_application(_settings(scope_path, database_path), dry_run=True) == 0
    assert database_path.exists()
    with SQLiteStorage(database_path) as storage:
        graph = AssetGraph(storage)
        assert {attrs["value"] for _, attrs in graph.graph.nodes(data=True)} == {"api.example.com"}


def test_seed_nodes_include_every_allowed_target_and_metadata(tmp_path: Path) -> None:
    scope = _scope()
    storage = SQLiteStorage(tmp_path / "seed.sqlite")
    graph = AssetGraph(storage)
    ids = seed_asset_graph_from_scope(scope, graph)
    assert len(ids) == 2
    assert len(set(ids)) == 2
    first, second = (graph.get_node(asset_id) for asset_id in ids)
    assert first == {"node_type": "seed_target", "value": "*.example.test",
                     "source": "scope.yaml", "target_type": "domain"}
    assert second == {"node_type": "seed_target", "value": "192.0.2.0/24",
                      "source": "scope.yaml", "target_type": "cidr"}
    assert seed_asset_graph_from_scope(scope, graph) == ids
    storage.close()


def test_dry_run_validates_and_seeds_without_llm_or_sandbox(tmp_path: Path) -> None:
    scope_path = _write_valid_scope(tmp_path)
    database_path = tmp_path / "dry-run.sqlite"

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("dry-run must not construct LLM, graph workflow, or sandbox")

    result = run_application(
        _settings(scope_path, database_path), dry_run=True,
        llm_factory=forbidden,
        workflow_builder=forbidden,
        sandbox_factory=forbidden,
    )
    assert result == 0
    with SQLiteStorage(database_path) as storage:
        graph = AssetGraph(storage)
        assert graph.graph.number_of_nodes() == 2
        assert {attrs["value"] for _, attrs in graph.graph.nodes(data=True)} == {
            "*.example.test", "192.0.2.0/24"
        }


def test_cli_dry_run_flag_is_forwarded_without_model_initialization(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope_path = _write_valid_scope(tmp_path)
    settings = _settings(scope_path, tmp_path / "cli.sqlite")
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    observed: dict[str, Any] = {}

    def fake_run(application_settings: Settings, **kwargs: Any) -> int:
        observed["settings"] = application_settings
        observed.update(kwargs)
        return 0

    monkeypatch.setattr("src.main.run_application", fake_run)
    assert main(["--scope", str(scope_path), "--database", str(tmp_path / "override.sqlite"),
                 "--max-iterations", "4", "--dry-run"]) == 0
    assert observed["dry_run"] is True
    assert observed["max_iterations"] == 4
    assert observed["settings"].scope_path == str(scope_path)
    assert observed["settings"].database_path == str(tmp_path / "override.sqlite")


def test_cli_gui_flag_starts_uvicorn_with_requested_address(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import sys
    import types

    settings = _settings(tmp_path / "scope.yaml", tmp_path / "memory.sqlite")
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    app_module = types.ModuleType("src.web.api")
    app_module.create_app = lambda **kwargs: {"app": kwargs}
    uvicorn_module = types.ModuleType("uvicorn")
    invoked: dict[str, Any] = {}
    uvicorn_module.run = lambda app, **kwargs: invoked.update(app=app, **kwargs)
    monkeypatch.setitem(sys.modules, "src.web.api", app_module)
    monkeypatch.setitem(sys.modules, "uvicorn", uvicorn_module)

    assert main(["--gui", "--host", "127.0.0.1", "--port", "8123"]) == 0
    assert invoked["host"] == "127.0.0.1" and invoked["port"] == 8123
    assert invoked["app"]["app"]["settings"] is settings


def test_non_dry_run_uses_bounded_workflow_cycles(tmp_path: Path) -> None:
    scope_path = _write_valid_scope(tmp_path)
    database_path = tmp_path / "run.sqlite"
    events: list[str] = []

    class FakeWorkflow:
        def __init__(self) -> None:
            self.cycles = 0

        def invoke(self, state: dict[str, Any]) -> dict[str, Any]:
            events.append("workflow")
            self.cycles += 1
            return {"intents": [object()] if self.cycles == 1 else [], "worker_results": []}

    class FakeSandbox:
        def __init__(self, **kwargs: Any) -> None:
            events.append("sandbox")

    workflow = FakeWorkflow()
    planners: list[Any] = []
    result = run_application(
        _settings(scope_path, database_path), max_iterations=5,
        llm_factory=lambda _settings, role: events.append(f"llm:{role}") or object(),
        workflow_builder=lambda planner, factory: planners.append(planner) or workflow,
        sandbox_factory=FakeSandbox,
    )
    assert result == 0
    assert workflow.cycles == 2
    assert events == ["sandbox", "llm:planner", "llm:worker", "workflow", "workflow"]
    assert planners[0].timeout_seconds == 120


def test_network_failure_stops_real_workflow_before_next_planner_cycle(tmp_path: Path) -> None:
    scope = _scope()
    scope["targets"]["allowed"] = [{"type": "domain", "value": "api.example.test"}]
    scope_path = _write_valid_scope(tmp_path, scope)
    planner_calls = []
    worker_calls = []

    def planner_model(prompt: str) -> dict[str, Any]:
        planner_calls.append(prompt)
        state = json.loads(prompt.split("Current state (JSON):\n", 1)[1])
        return {"intents": [{"type": "recon", "objective": "Check host",
                              "target_asset_id": state["asset_graph"]["nodes"][0]["id"]}]}

    def worker_model(prompt: str) -> str:
        worker_calls.append(prompt)
        return "print('test')"

    class BrokenSandbox:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def network_state(self, *args: Any) -> None:
            raise RuntimeError("Docker inspection failed")

        def run_script(self, *args: Any, **kwargs: Any) -> None:
            pytest.fail("Sandbox execution must not start")

    result = run_application(
        _settings(scope_path, tmp_path / "memory.sqlite"), max_iterations=5,
        llm_factory=lambda _, role: planner_model if role == "planner" else worker_model,
        sandbox_factory=BrokenSandbox,
    )
    assert result != 0
    assert len(planner_calls) == len(worker_calls) == 1


@pytest.mark.parametrize(("statuses", "fatal", "expected"), [
    ([ActionStatus.ERROR], False, 1),
    ([ActionStatus.ERROR, ActionStatus.TIMEOUT], False, 1),
    ([ActionStatus.ERROR, ActionStatus.SUCCESS], False, 0),
    ([ActionStatus.SUCCESS, ActionStatus.ERROR], True, 1),
])
def test_run_outcome_uses_current_run_actions(tmp_path: Path, statuses, fatal: bool, expected: int) -> None:
    scope_path = _write_valid_scope(tmp_path)
    calls = []
    intent = Intent(target_asset_id="test", status=IntentStatus.BLOCKED if fatal else IntentStatus.FAILED)
    actions = [ActionLog(intent_id=intent.id, status=status) for status in statuses]
    result = WorkerResult(intent=intent, actions=actions,
                          fatal_error="RuntimeError:sandbox.network_state" if fatal else None)

    class Workflow:
        def invoke(self, state):
            calls.append(1)
            return {"intents": [], "worker_results": [result]}

    code = run_application(_settings(scope_path, tmp_path / "memory.sqlite"),
                           llm_factory=lambda *_: object(), sandbox_factory=lambda **_: object(),
                           workflow_builder=lambda *_: Workflow())
    assert code == expected
    assert len(calls) == 1


def test_run_with_only_skipped_intents_returns_failure(tmp_path: Path) -> None:
    scope_path = _write_valid_scope(tmp_path)
    result = WorkerResult(intent=Intent(target_asset_id="test", status=IntentStatus.SKIPPED))
    calls = []

    class Workflow:
        def invoke(self, state):
            calls.append(1)
            return {"intents": [object()], "worker_results": [result]}

    code = run_application(_settings(scope_path, tmp_path / "memory.sqlite"),
                           llm_factory=lambda *_: object(), sandbox_factory=lambda **_: object(),
                           workflow_builder=lambda *_: Workflow(), max_iterations=5)
    assert code == 1
    assert len(calls) == 2


def test_settings_load_dotenv_and_enforce_safe_bounds(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=file-secret\nMAX_RETRIES=2\nMAX_OUTPUT_CHARS=1500\n", encoding="utf-8")
    settings = Settings.from_env(env_file, environ={"OPENAI_API_KEY": "process-secret"})
    assert settings.openai_api_key == "process-secret"
    assert settings.max_retries == 2
    assert settings.max_output_chars == 1_500
    assert "process-secret" not in repr(settings)
    with pytest.raises(SettingsError):
        Settings.from_env(env_file, environ={"MAX_RETRIES": "4"})


def test_settings_load_host_tools_sdk_path(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("HOST_TOOLS_SDK_PATH=C:/host/repo/sandbox_env/tools_sdk\n", encoding="utf-8")
    settings = Settings.from_env(env_file, environ={})
    assert settings.host_tools_sdk_path == "C:/host/repo/sandbox_env/tools_sdk"


def test_init_creates_local_lab_template_and_is_idempotent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / ".env.example").write_text("LLM_PROVIDER=openai\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: pytest.fail("--init must not load settings")))

    assert main(["--init"]) == 0
    env_path = tmp_path / ".env"
    scope_path = tmp_path / "config" / "scope.yaml"
    assert (tmp_path / "workspace").is_dir()
    assert (tmp_path / "reports").is_dir()
    assert env_path.read_text(encoding="utf-8") == "LLM_PROVIDER=openai\n"
    created_scope = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    assert created_scope["sandbox_network"] == {
        "mode": "internal_lab", "lab_network_name": "artex-lab",
        "lab_target_services": ["juice-shop"], "egress_allowlist": [],
        "deny_host_network": True,
    }

    env_path.write_text("OPENAI_API_KEY=keep-this\n", encoding="utf-8")
    scope_path.write_text("custom: scope\n", encoding="utf-8")
    assert main(["--init"]) == 0
    assert env_path.read_text(encoding="utf-8") == "OPENAI_API_KEY=keep-this\n"
    assert scope_path.read_text(encoding="utf-8") == "custom: scope\n"

    assert main(["--init", "--force"]) == 0
    assert env_path.read_text(encoding="utf-8") == "LLM_PROVIDER=openai\n"
    assert yaml.safe_load(scope_path.read_text(encoding="utf-8"))["version"] == 1


def test_initialize_project_creates_missing_only_and_requires_env_example(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match=".env.example"):
        initialize_project(tmp_path)
    assert (tmp_path / "workspace").is_dir()
    assert (tmp_path / "reports").is_dir()


def test_force_flag_without_init_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit):
        main(["--force"])


def test_seed_node_has_no_finding_or_synthetic_action_evidence(tmp_path: Path) -> None:
    storage = SQLiteStorage(tmp_path / "seed-no-finding.sqlite")
    graph = AssetGraph(storage)
    ids = seed_asset_graph_from_scope(_scope(), graph)
    assert storage.list_findings() == []
    assert storage.list_action_logs() == []
    assert all(graph.has_node(asset_id) for asset_id in ids)
    storage.close()
