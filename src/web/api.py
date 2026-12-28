"""Local web dashboard API with scope-aware run controls and log streaming."""

import asyncio
from contextlib import asynccontextmanager
import logging
import os
import ipaddress
import re
import subprocess
import tempfile
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import urlsplit
from uuid import uuid4

import yaml
from dotenv import dotenv_values
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from config.settings import PROVIDER_DEFAULT_BASE_URLS, SUPPORTED_PROVIDERS, Settings, SettingsError
from src.harness.guardrails import ScopeConfigurationError, _target_matches, load_scope
from src.memory.asset_graph import AssetGraph
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage
from src.reporting.report_generator import export_report
from src.telemetry import RunMetrics, invoke_with_usage, token_usage

LOGGER = logging.getLogger("artex_lite.web")
DEFAULT_RUN_OBJECTIVE = "Perform a bounded, non-destructive assessment of the authorized targets."
API_KEY_MASK = "********"
LLM_TEST_PROMPT = "Reply with OK"
DEFAULT_LLM_TEST_TIMEOUT_SECONDS = 15.0
ProviderName = Literal["openrouter", "openai", "anthropic", "google_genai", "ollama"]


def create_chat_model(settings: Settings, role: str) -> Any:
    """Build a chat model through the shared src.main factory.

    The lazy import keeps this module free of a circular import while letting
    tests monkeypatch either ``src.web.api.create_chat_model`` or
    ``src.main.create_chat_model``.
    """
    from src.main import create_chat_model as builder
    return builder(settings, role)


PROVIDER_API_KEY_ENV = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "google_genai": "GOOGLE_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}


def _clean_text(value: str, field_name: str, max_length: int, *, allow_empty: bool = False) -> str:
    """Trim and validate one short text field destined for the dotenv file."""
    cleaned = value.strip()
    if not cleaned and not allow_empty:
        raise ValueError(f"{field_name} must not be blank")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} must be at most {max_length} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError(f"{field_name} must not contain control characters")
    return cleaned


def _clean_base_url(value: str) -> str:
    """Validate an optional HTTP(S) provider base URL."""
    cleaned = value.strip()
    if not cleaned:
        return ""
    if len(cleaned) > 500 or "\\" in cleaned or any(char.isspace() or ord(char) < 32 for char in cleaned):
        raise ValueError("base_url must be a valid HTTP(S) URL")
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError as exc:
        raise ValueError("base_url must be a valid HTTP(S) URL") from exc
    if (parts.scheme.lower() not in {"http", "https"} or not parts.hostname
            or parts.username is not None or parts.password is not None or port == 0):
        raise ValueError("base_url must be a valid HTTP(S) URL")
    return cleaned


class LLMRoleConfig(BaseModel):
    """Validated provider configuration for one Planner or Worker role."""

    model_config = ConfigDict(extra="forbid")

    provider: ProviderName
    base_url: str = Field(default="", max_length=500)
    model: str = Field(min_length=1, max_length=120)
    api_key: str = Field(default="", max_length=500)

    @field_validator("base_url", "api_key", mode="before")
    @classmethod
    def none_to_empty(cls, value: Any) -> Any:
        """Treat explicit nulls from JSON forms as empty strings."""
        return "" if value is None else value

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        """Accept blank or a syntactically valid HTTP(S) URL."""
        return _clean_base_url(value)

    @field_validator("model")
    @classmethod
    def validate_model(cls, value: str) -> str:
        """Require a non-blank model identifier."""
        return _clean_text(value, "model", 120)

    @field_validator("api_key")
    @classmethod
    def validate_api_key(cls, value: str) -> str:
        """Allow blank keys (preserve/fallback) but reject control characters."""
        return _clean_text(value, "api_key", 500, allow_empty=True)


class LLMConfigRequest(BaseModel):
    """Validated Planner/Worker settings and Planner limits to persist."""

    model_config = ConfigDict(extra="forbid")

    planner: LLMRoleConfig
    worker: LLMRoleConfig
    planner_max_tokens: int | None = Field(default=None, ge=256, le=32_768)
    planner_timeout_seconds: int | None = Field(default=None, ge=5, le=3_600)


class LLMTestRequest(LLMRoleConfig):
    """One role's configuration to probe with a lightweight prompt."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["planner", "worker"]
    timeout_seconds: float = Field(default=DEFAULT_LLM_TEST_TIMEOUT_SECONDS, gt=0, le=60)


class StartRunRequest(BaseModel):
    """Validated options for a bounded background orchestration run."""

    model_config = ConfigDict(extra="forbid")

    dry_run: bool = False
    max_iterations: int | None = Field(default=None, ge=1, le=1_000)
    target: str | None = None
    task: str | None = Field(default=None, max_length=1000)
    network_profile: Literal["none", "internal_lab", "scoped_egress"] | None = None
    planner_provider: ProviderName | None = None
    worker_provider: ProviderName | None = None
    planner_model: str | None = Field(default=None, min_length=1, max_length=120)
    worker_model: str | None = Field(default=None, min_length=1, max_length=120)


def _mask_api_key(value: str | None) -> str | None:
    """Return a display-safe masked API key without exposing the secret."""
    if not value:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if len(stripped) > 4:
        return f"{API_KEY_MASK}{stripped[-4:]}"
    return API_KEY_MASK


def _is_masked_key(value: str | None) -> bool:
    """Detect blank or masked form values that mean 'keep the saved key'."""
    if not value:
        return False
    return any(marker in value for marker in ("*", "•", "●", "…"))


def _role_llm_config(settings: Settings, role: str) -> dict[str, Any]:
    """Build the frontend-safe config view for Planner or Worker."""
    if role == "planner":
        provider, model = settings.planner_provider, settings.planner_model
    else:
        provider, model = settings.worker_provider, settings.worker_model
    key = settings.api_key_for_role(role)
    return {
        "provider": provider,
        "base_url": settings.base_url_for(role) or "",
        "model": model,
        "api_key": _mask_api_key(key),
        "api_key_configured": bool(key),
    }


def _llm_config_payload(settings: Settings) -> dict[str, Any]:
    """Return masked active Planner/Worker settings and Planner bounds."""
    return {
        "planner": _role_llm_config(settings, "planner"),
        "worker": _role_llm_config(settings, "worker"),
        "planner_max_tokens": settings.planner_max_tokens,
        "planner_timeout_seconds": settings.planner_timeout_seconds,
    }


def _read_env_values(path: Path) -> dict[str, str]:
    """Read dotenv values without modifying the file."""
    if not path.is_file():
        return {}
    try:
        return {key: value for key, value in dotenv_values(path).items() if value is not None}
    except (OSError, UnicodeError):
        return {}


_ENV_ASSIGNMENT = re.compile(
    r"^(?P<prefix>\s*(?:export\s+)?)(?P<key>[A-Za-z_][A-Za-z0-9_]*)(?P<sep>\s*=\s*)(?P<value>.*)$")
_SAFE_ENV_VALUE = re.compile(r"^[A-Za-z0-9_./:@+\-]+$")


def _format_env_value(value: str) -> str:
    """Format a dotenv value, quoting only when required."""
    if value == "":
        return ""
    if _SAFE_ENV_VALUE.fullmatch(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _split_line_ending(line: str) -> tuple[str, str]:
    """Split one line from its original newline sequence."""
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n") or line.endswith("\r"):
        return line[:-1], line[-1]
    return line, ""


def _update_env_file(path: Path, updates: dict[str, str]) -> None:
    """Atomically update selected keys while preserving comments and other lines."""
    try:
        with path.open("r", encoding="utf-8", newline="") as handle:
            lines = handle.read().splitlines(keepends=True)
    except FileNotFoundError:
        lines = []
    newline = "\n"
    for line in lines:
        _, ending = _split_line_ending(line)
        if ending:
            newline = ending
            break
    matched: set[str] = set()
    output: list[str] = []
    for line in lines:
        body, ending = _split_line_ending(line)
        match = _ENV_ASSIGNMENT.match(body)
        if match and match.group("key") in updates:
            key = match.group("key")
            matched.add(key)
            output.append(
                f"{match.group('prefix')}{key}{match.group('sep')}"
                f"{_format_env_value(updates[key])}{ending}")
        else:
            output.append(line)
    pending = {key: value for key, value in updates.items() if key not in matched}
    if pending:
        if output and not _split_line_ending(output[-1])[1]:
            output[-1] += newline
        for key, value in pending.items():
            output.append(f"{key}={_format_env_value(value)}{newline}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="") as handle:
            handle.write("".join(output))
        os.replace(temporary, path)
    except Exception:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _elapsed_ms(started: float) -> int:
    """Return elapsed wall-clock milliseconds as a non-negative integer."""
    return max(0, int(round((time.perf_counter() - started) * 1000)))


def _response_preview(response: Any, limit: int = 300) -> str:
    """Extract readable text from a LangChain or provider response."""
    content: Any
    if isinstance(response, dict):
        content = response.get("content", response.get("text", response))
    else:
        content = getattr(response, "content", response)
    if isinstance(content, str):
        text = content
    elif isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                block = getattr(item, "text", None)
                if isinstance(block, str):
                    parts.append(block)
        text = "".join(parts)
    elif content is None:
        text = ""
    else:
        text = str(content)
    text = text.strip()
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _format_llm_error(exc: BaseException, *, provider: str, model: str, base_url: str,
                      timeout_seconds: float, api_key: str = "") -> str:
    """Convert provider exceptions into concise, secret-free messages."""
    if isinstance(exc, TimeoutError):
        return (f"Connection timed out after {timeout_seconds:g}s. Check that the "
                f"{provider} endpoint is reachable and the Base URL is correct.")
    raw = f"{type(exc).__name__}: {exc}"
    if api_key and api_key != "ollama" and len(api_key) >= 4:
        raw = raw.replace(api_key, "***")
    lowered = raw.lower()
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int) or isinstance(status, bool):
        code = getattr(exc, "status", None)
        status = code if isinstance(code, int) and not isinstance(code, bool) else None
    if status is None:
        found = re.search(r"\b(400|401|403|404|429|500|502|503)\b", raw)
        if found:
            status = int(found.group(1))
    if "timeout" in lowered or "timed out" in lowered:
        return (f"Connection timed out after {timeout_seconds:g}s. Check that the "
                f"{provider} endpoint is reachable and the Base URL is correct.")
    connection_markers = (
        "connection refused", "connecterror", "connection error", "failed to establish",
        "max retries exceeded", "all connection attempts failed", "name or service not known",
        "getaddrinfo failed", "winerror 10061", "connection reset", "network is unreachable",
        "nodename nor servname provided",
    )
    if any(marker in lowered for marker in connection_markers):
        target = base_url or PROVIDER_DEFAULT_BASE_URLS.get(provider, provider)
        if provider == "ollama":
            return (f"Connection refused by Ollama at {target}. Make sure Ollama is running "
                    "and the Base URL is correct.")
        return (f"Could not connect to {provider} at {target}. "
                "Check the Base URL and network connectivity.")
    auth_markers = ("authenticationerror", "invalid api key", "incorrect api key",
                    "api_key_invalid", "api key not valid", "unauthorized", "invalid x-api-key")
    if status == 401 or any(marker in lowered for marker in auth_markers):
        return f"Authentication failed (HTTP {status or 401}). Check the API key for {provider}."
    if status == 403:
        return (f"Authentication or authorization failed (HTTP 403). "
                f"Check the API key and permissions for {provider}.")
    model_markers = ("model_not_found", "not_found_error", "model not found", "no such model",
                     "unknown model", "does not exist", "invalid model", "not found")
    if ("model" in lowered and any(marker in lowered for marker in model_markers)) or (
            provider == "ollama" and status == 404):
        hint = f" Pull it first with `ollama pull {model}`." if provider == "ollama" else ""
        return f"Model '{model}' was not found on {provider}. Check the model name.{hint}"
    if status == 404:
        target = base_url or "the configured Base URL"
        return (f"Endpoint not found (HTTP 404) for {provider} at {target}. "
                "Check the Base URL and model name.")
    if status == 429:
        return f"Rate limited (HTTP 429) by {provider}. Try again later."
    if status is not None and status >= 500:
        return f"{provider} service error (HTTP {status}). Try again later. Details: {raw[:300]}"
    return raw[:500]


def _test_result(*, ok: bool, role: str, provider: str, model: str, latency_ms: int,
                 response_preview: str = "", usage: dict[str, Any] | None = None,
                 error: str | None = None) -> dict[str, Any]:
    """Build the stable response contract for /api/llm/test."""
    return {
        "ok": ok,
        "role": role,
        "provider": provider,
        "model": model,
        "latency_ms": latency_ms,
        "response_preview": response_preview,
        "usage": usage,
        "error": error,
    }


def _parse_scoped_target(value: str, scope: dict[str, Any]) -> tuple[str, str | None]:
    """Validate a host or HTTP URL against the existing host-level scope rules.

    Scope rules describe hosts, IPs and CIDRs, not ports. A URL port must be
    syntactically valid; runtime guardrails still enforce the host scope.
    """
    if not value or len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError("Target must be a valid host or HTTP(S) URL")
    is_url = "://" in value
    try:
        parts = urlsplit(value if is_url else "//" + value)
        host, port = parts.hostname, parts.port
        if (not host or parts.username is not None or parts.password is not None
                or (is_url and parts.scheme.lower() not in {"http", "https"})
                or (not is_url and (parts.path or parts.query or parts.fragment))
                or parts.netloc.endswith(":") or port == 0):
            raise ValueError("Invalid target URL or host")
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority += f":{port}"
        if parts.netloc.lower() != authority.lower():
            raise ValueError("Invalid target authority")
    except ValueError as exc:
        raise ValueError("Invalid target URL or host") from exc
    if "%" in host:
        raise ValueError("Encoded or scoped hostnames are not supported")
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if (len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                    for label in host.split("."))):
            raise ValueError("Invalid target hostname") from None
    targets = scope["targets"]
    if any(_target_matches(host, rule) for rule in targets["denied"]):
        raise ValueError("Target is explicitly denied by scope")
    if not any(_target_matches(host, rule) for rule in targets["allowed"]):
        raise ValueError("Target is outside targets.allowed")
    return host, value if is_url else None


class LogBroker(logging.Handler):
    """Fan out bounded application log records to connected WebSockets."""

    def __init__(self, max_queue: int = 200) -> None:
        super().__init__(level=logging.INFO)
        self.max_queue = max_queue
        self._lock = threading.Lock()
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str]]] = set()
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue[str]:
        """Create and register a bounded per-client async message queue."""
        channel: asyncio.Queue[str] = asyncio.Queue(maxsize=self.max_queue)
        with self._lock:
            self._subscribers.add((loop, channel))
        return channel

    def unsubscribe(self, channel: asyncio.Queue[str]) -> None:
        """Remove a WebSocket message queue when its client disconnects."""
        with self._lock:
            self._subscribers = {(loop, item) for loop, item in self._subscribers if item is not channel}

    def emit(self, record: logging.LogRecord) -> None:
        """Send one truncated, formatted record to current subscribers."""
        message = self.format(record)[-2_000:]
        with self._lock:
            subscribers = tuple(self._subscribers)
        for loop, channel in subscribers:
            if loop.is_closed():
                self.unsubscribe(channel)
                continue
            loop.call_soon_threadsafe(self._enqueue, channel, message)

    @staticmethod
    def _enqueue(channel: asyncio.Queue[str], message: str) -> None:
        """Keep the newest messages when a slow client fills its queue."""
        if channel.full():
            try:
                channel.get_nowait()
            except asyncio.QueueEmpty:
                pass
        channel.put_nowait(message)


class RunController:
    """Run at most one orchestration thread and expose a cooperative stop."""

    def __init__(self, run_func: Callable[..., int], on_finish: Callable[[RunMetrics], None] | None = None) -> None:
        self.run_func = run_func
        self.on_finish = on_finish
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._metrics: RunMetrics | None = None
        self._stop_event = threading.Event()
        self._state: dict[str, Any] = {
            "status": "idle", "run_id": None, "started_at": None,
            "finished_at": None, "exit_code": None, "error": None,
        }

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe copy of current run state."""
        with self._lock:
            return {**self._state, "metrics": self._metrics.snapshot() if self._metrics else None}

    def active(self) -> bool:
        """Return whether a run is starting, active, or stopping."""
        with self._lock:
            return self._state["status"] in {"starting", "running", "stopping"}

    def start(self, settings: Settings, request: StartRunRequest,
              target_url: str | None = None) -> dict[str, Any]:
        """Start one worker thread or raise when another run is active."""
        with self._lock:
            if self.active():
                raise RuntimeError("An assessment run is already active")
            effective_settings = replace(
                settings,
                planner_provider=request.planner_provider or settings.planner_provider,
                worker_provider=request.worker_provider or settings.worker_provider,
                planner_model=request.planner_model or settings.planner_model,
                worker_model=request.worker_model or settings.worker_model,
            )
            if not request.dry_run:
                effective_settings.model_config("planner")
                effective_settings.model_config("worker")
            self._stop_event = threading.Event()
            run_id = str(uuid4())
            self._metrics = RunMetrics(run_id)
            self._state = {
                "status": "starting", "run_id": run_id,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None, "exit_code": None, "error": None,
                "dry_run": request.dry_run,
            }
            self._thread = threading.Thread(
                target=self._execute,
                kwargs={"settings": effective_settings, "request": request, "target_url": target_url},
                name=f"artex-run-{run_id[:8]}", daemon=True,
            )
            self._thread.start()
            return dict(self._state)

    def stop(self) -> dict[str, Any]:
        """Request cooperative stop at the next orchestration cycle boundary."""
        with self._lock:
            if self._state["status"] not in {"starting", "running"}:
                raise RuntimeError("There is no active run to stop")
            self._stop_event.set()
            self._state["status"] = "stopping"
            return dict(self._state)

    def _execute(self, settings: Settings, request: StartRunRequest, target_url: str | None) -> None:
        """Run the validated CLI orchestration function and record its result."""
        with self._lock:
            if self._state["status"] == "starting":
                self._state["status"] = "running"
        LOGGER.info("Run %s started (dry_run=%s)", self._state["run_id"], request.dry_run)
        error: str | None = None
        try:
            if self._stop_event.is_set():
                LOGGER.info("Run %s was stopped before orchestration began", self._state["run_id"])
                exit_code = 0
            else:
                optional = {"task": (request.task or "").strip() or DEFAULT_RUN_OBJECTIVE}
                if target_url:
                    optional["target_url"] = target_url
                exit_code = self.run_func(
                    settings,
                    dry_run=request.dry_run,
                    max_iterations=request.max_iterations,
                    stop_event=self._stop_event,
                    target_filter=request.target,
                    network_profile=request.network_profile,
                    metrics=self._metrics,
                    **optional,
                )
        except Exception as exc:  # Defensive boundary for background thread failures.
            LOGGER.exception("Run %s failed unexpectedly", self._state["run_id"])
            exit_code, error = 1, f"{type(exc).__name__}: {exc}"
        assert self._metrics is not None
        self._metrics.finish("failed" if exit_code else ("stopped" if self._stop_event.is_set() else "completed"))
        if self.on_finish is not None and (exit_code != 0 or not self._stop_event.is_set()):
            try:
                self.on_finish(self._metrics)
            except Exception as exc:
                LOGGER.exception("Unable to export live report for run %s", self._state["run_id"])
                exit_code = exit_code or 1
                self._metrics.finish("failed")
                report_error = f"Live report export failed: {type(exc).__name__}: {exc}"
                error = f"{error}. {report_error}" if error else report_error
        with self._lock:
            stopped = self._stop_event.is_set()
            self._state.update({
                "status": "failed" if exit_code != 0 else ("stopped" if stopped else "completed"),
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "exit_code": exit_code,
                "error": error or (f"Orchestration failed with exit code {exit_code}; see execution logs"
                                   if exit_code != 0 else None),
            })
        LOGGER.info("Run %s finished (status=%s, exit_code=%s)",
                    self._state["run_id"], self._state["status"], exit_code)


def create_app(settings: Settings | None = None, project_root: str | Path | None = None,
               run_func: Callable[..., int] | None = None,
               scope_preparer: Callable[..., dict[str, Any]] | None = None,
               docker_probe: Callable[[], dict[str, Any]] | None = None,
               llm_factory: Callable[[Settings, str], Any] | None = None) -> FastAPI:
    """Create the FastAPI application and bind its routes to project resources.

    Args:
        settings: Optional preloaded settings; environment settings are used by default.
        project_root: Root directory used to resolve relative config, database,
            report, static, logo, and ``.env`` paths.
        run_func: Injectable orchestration entry point for tests and embedding.
        scope_preparer: Injectable helper applying scope-narrowing run options.
        docker_probe: Optional Docker availability checker.
        llm_factory: Injectable chat-model builder for LLM connection tests.

    Returns:
        Configured FastAPI app. GUI startup is separate from the CLI run path.

    Example:
        ``uvicorn.run(create_app(), host="127.0.0.1", port=8000)``
    """
    if run_func is None or scope_preparer is None:
        from src.main import prepare_run_scope, run_application
        run_func = run_func or run_application
        scope_preparer = scope_preparer or prepare_run_scope
    root = Path(project_root or Path.cwd()).expanduser().resolve()
    app_settings = settings or Settings.from_env(root / ".env")
    def publish_live_report(metrics: RunMetrics) -> None:
        """Export the latest persisted memory after a Web GUI run finishes."""
        if app_settings.database_path == ":memory:":
            raise ValueError("Live report requires a file-backed SQLite database")
        path = database_path()
        output = root / "workspace"
        output.mkdir(parents=True, exist_ok=True)
        with SQLiteStorage(path) as storage, tempfile.TemporaryDirectory(dir=output) as staging:
            storage.save_run_metrics(metrics.snapshot())
            try:
                markdown, json_path = export_report(AssetGraph(storage), ExplorationGraph(storage), storage,
                                                    Path(staging) / "live-report")
                os.replace(markdown, output / "live-report.md")
                os.replace(json_path, output / "live-report.json")
            except Exception:
                metrics.finish("failed")
                storage.save_run_metrics(metrics.snapshot())
                raise
        LOGGER.info("Updated live reports in %s", output)

    controller = RunController(run_func, on_finish=publish_live_report)
    logs = LogBroker()
    app_logger = logging.getLogger("artex_lite")
    app_logger.addHandler(logs)
    if app_logger.level == logging.NOTSET or app_logger.level > logging.INFO:
        app_logger.setLevel(logging.INFO)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        """Detach the app log handler when the ASGI server shuts down."""
        try:
            yield
        finally:
            app_logger.removeHandler(logs)

    app = FastAPI(title="ARTEX-code", version="0.1.0", lifespan=lifespan)
    app.state.run_controller = controller
    app.state.log_broker = logs
    app.state.settings = app_settings
    app.state.project_root = root
    app.mount("/assets", StaticFiles(directory=root / "docs" / "assets", check_dir=False), name="assets")

    def config_path() -> Path:
        """Resolve the active scope path within the configured project root."""
        path = Path(app_settings.scope_path).expanduser()
        return path.resolve() if path.is_absolute() else (root / path).resolve()

    def database_path() -> Path:
        """Resolve the active SQLite path within the configured project root."""
        path = Path(app_settings.database_path).expanduser()
        return path.resolve() if path.is_absolute() else (root / path).resolve()

    def env_path() -> Path:
        """Resolve the local dotenv file inside the configured project root."""
        return (root / ".env").resolve()

    llm_config_lock = threading.Lock()

    def read_scope_document() -> dict[str, Any]:
        """Read YAML without trusting it for an assessment run."""
        path = config_path()
        if not path.is_file():
            raise HTTPException(status_code=404, detail="scope.yaml was not found")
        try:
            value = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=f"Unable to read scope.yaml: {exc}") from exc
        if not isinstance(value, dict):
            raise HTTPException(status_code=422, detail="scope.yaml must contain a YAML mapping")
        return value

    def validated_scope() -> dict[str, Any]:
        """Fully validate authorization, dates, shape, and network policy."""
        try:
            return load_scope(config_path())
        except (ScopeConfigurationError, OSError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/")
    def dashboard() -> FileResponse:
        """Serve the lightweight single-page dashboard."""
        return FileResponse(Path(__file__).parent / "static" / "index.html", media_type="text/html")

    @app.get("/static/app.js")
    def dashboard_script() -> FileResponse:
        """Serve the dashboard's separate Vanilla JS module."""
        return FileResponse(Path(__file__).parent / "static" / "app.js",
                            media_type="text/javascript; charset=utf-8")

    @app.get("/static/logo.jpg")
    def logo() -> FileResponse:
        """Serve the repository logo used by the dashboard."""
        logo_path = root / "docs" / "assets" / "logo.jpg"
        if not logo_path.is_file():
            raise HTTPException(status_code=404, detail="Project logo is unavailable")
        return FileResponse(logo_path, media_type="image/jpeg")

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        """Return active scope profile, target list, Docker, models, and run state."""
        try:
            raw = read_scope_document()
            valid, error = True, None
        except HTTPException as exc:
            raw, valid, error = {}, False, str(exc.detail)
        active_scope = raw
        if valid:
            try:
                active_scope = load_scope(config_path())
            except (ScopeConfigurationError, OSError, ValueError) as exc:
                valid, error = False, str(exc)
        providers = [name for name in ("openai", "anthropic", "google_genai", "openrouter")
                     if app_settings.api_key_for(name)]
        if "ollama" not in providers:
            providers.append("ollama")
        return {
            "configuration_valid": valid,
            "configuration_error": error,
            "network_profile": active_scope.get("sandbox_network", {}).get("mode", "none"),
            "targets": active_scope.get("targets", {}).get("allowed", []),
            "denied_targets": active_scope.get("targets", {}).get("denied", []),
            "docker": (docker_probe or _probe_docker)(),
            "models": {"planner_provider": app_settings.planner_provider,
                       "worker_provider": app_settings.worker_provider,
                       "planner_model": app_settings.planner_model,
                       "worker_model": app_settings.worker_model,
                       "available_providers": providers},
            "run": controller.snapshot(),
        }

    @app.get("/api/config/scope")
    def get_scope() -> dict[str, Any]:
        """Return the scope document and a non-mutating guardrail validation result."""
        scope = read_scope_document()
        try:
            load_scope(config_path())
            validation = {"valid": True, "error": None}
        except (ScopeConfigurationError, OSError, ValueError) as exc:
            validation = {"valid": False, "error": str(exc)}
        return {"scope": scope, "validation": validation}

    @app.put("/api/config/scope")
    def put_scope(scope: dict[str, Any]) -> dict[str, Any]:
        """Validate and atomically save an authorized scope document."""
        if controller.active():
            raise HTTPException(status_code=409, detail="Cannot change scope while a run is active")
        path = config_path()
        if not path.parent.is_dir():
            raise HTTPException(status_code=404, detail="Scope configuration directory was not found")
        temp_path = path.with_name(f".{path.stem}.{uuid4().hex}.tmp{path.suffix or '.yaml'}")
        try:
            temp_path.write_text(yaml.safe_dump(scope, sort_keys=False, allow_unicode=True), encoding="utf-8")
            validated = load_scope(temp_path)
            if validated["sandbox_network"].get("mode", "none") == "scoped_egress":
                # Schema validation is not a runtime firewall; saving is allowed,
                # but no run can start until an enforcement adapter exists.
                LOGGER.warning("Saved scoped_egress policy; execution remains disabled without an adapter")
            os.replace(temp_path, path)
        except (ScopeConfigurationError, OSError, ValueError, yaml.YAMLError) as exc:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise HTTPException(status_code=422, detail=f"Scope rejected: {exc}") from exc
        return {"saved": True, "network_profile": validated["sandbox_network"].get("mode", "none")}

    @app.get("/api/llm/config")
    def get_llm_config() -> dict[str, Any]:
        """Return masked active Planner/Worker LLM settings and Planner bounds."""
        return _llm_config_payload(app_settings)

    @app.post("/api/llm/config")
    def save_llm_config(request: LLMConfigRequest) -> dict[str, Any]:
        """Validate and persist Planner/Worker LLM settings to the local .env file."""
        nonlocal app_settings
        path = env_path()
        with llm_config_lock:
            existing_values = _read_env_values(path)
            updates: dict[str, str] = {}
            for role, role_config in (("planner", request.planner), ("worker", request.worker)):
                prefix = role.upper()
                updates[f"{prefix}_PROVIDER"] = role_config.provider
                updates[f"{prefix}_MODEL"] = role_config.model
                updates[f"{prefix}_BASE_URL"] = role_config.base_url
                if role_config.api_key and not _is_masked_key(role_config.api_key):
                    updates[f"{prefix}_API_KEY"] = role_config.api_key
            max_tokens = (request.planner_max_tokens if request.planner_max_tokens is not None
                          else app_settings.planner_max_tokens)
            timeout_seconds = (request.planner_timeout_seconds
                               if request.planner_timeout_seconds is not None
                               else app_settings.planner_timeout_seconds)
            updates["PLANNER_MAX_TOKENS"] = str(max_tokens)
            updates["PLANNER_TIMEOUT_SECONDS"] = str(timeout_seconds)
            try:
                _update_env_file(path, updates)
            except (OSError, UnicodeError) as exc:
                raise HTTPException(status_code=500,
                                    detail=f"Unable to update {path.name}: {exc}") from exc

            def resolve_key(role: str, submitted: str) -> str | None:
                """Prefer a newly submitted key, otherwise keep the stored role key."""
                if submitted and not _is_masked_key(submitted):
                    return submitted
                stored = existing_values.get(f"{role.upper()}_API_KEY")
                if isinstance(stored, str) and stored.strip():
                    return stored.strip()
                return app_settings.planner_api_key if role == "planner" else app_settings.worker_api_key

            app_settings = replace(
                app_settings,
                planner_provider=request.planner.provider,
                planner_model=request.planner.model,
                planner_base_url=request.planner.base_url or None,
                planner_api_key=resolve_key("planner", request.planner.api_key),
                worker_provider=request.worker.provider,
                worker_model=request.worker.model,
                worker_base_url=request.worker.base_url or None,
                worker_api_key=resolve_key("worker", request.worker.api_key),
                planner_max_tokens=max_tokens,
                planner_timeout_seconds=timeout_seconds,
            )
            app.state.settings = app_settings
        result = _llm_config_payload(app_settings)
        result["saved"] = True
        return result

    @app.post("/api/llm/test")
    def test_llm_connection(request: LLMTestRequest) -> dict[str, Any]:
        """Probe one role's LLM endpoint with a short timeout and clear errors."""
        role, provider, model = request.role, request.provider, request.model
        saved_role_key = app_settings.planner_api_key if role == "planner" else app_settings.worker_api_key
        saved_key = saved_role_key or app_settings.api_key_for(provider)
        if not saved_key:
            env_values = _read_env_values(env_path())
            saved_key = (env_values.get(f"{role.upper()}_API_KEY") or "").strip() or None
            if not saved_key and provider in PROVIDER_API_KEY_ENV:
                saved_key = (env_values.get(PROVIDER_API_KEY_ENV[provider]) or "").strip() or None
        if request.api_key and not _is_masked_key(request.api_key):
            api_key = request.api_key
        else:
            api_key = saved_key or ""
        if not api_key and provider == "ollama":
            api_key = "ollama"
        if not api_key:
            return _test_result(ok=False, role=role, provider=provider, model=model,
                                latency_ms=0, error=f"API key is required for provider {provider}.")
        effective_base_url = request.base_url or PROVIDER_DEFAULT_BASE_URLS.get(provider, "")
        test_settings = replace(app_settings, **{
            f"{role}_provider": provider,
            f"{role}_model": model,
            f"{role}_base_url": request.base_url or None,
            f"{role}_api_key": api_key,
        })
        timeout_seconds = float(request.timeout_seconds)
        started = time.perf_counter()
        try:
            factory = llm_factory or create_chat_model
            llm = factory(test_settings, role)
            response = invoke_with_usage(llm, LLM_TEST_PROMPT, role, None,
                                         timeout_seconds=timeout_seconds)
        except Exception as exc:
            latency_ms = _elapsed_ms(started)
            error = _format_llm_error(exc, provider=provider, model=model,
                                      base_url=effective_base_url,
                                      timeout_seconds=timeout_seconds, api_key=api_key)
            LOGGER.info("LLM connection test failed (role=%s provider=%s model=%s): %s",
                        role, provider, model, error)
            return _test_result(ok=False, role=role, provider=provider, model=model,
                                latency_ms=latency_ms, error=error)
        return _test_result(
            ok=True, role=role, provider=provider, model=model,
            latency_ms=_elapsed_ms(started),
            response_preview=_response_preview(response),
            usage=token_usage(response),
        )

    @app.post("/api/runs/start", status_code=202)
    def start_run(request: StartRunRequest) -> dict[str, Any]:
        """Validate the live scope and start a cooperative background run."""
        scope = validated_scope()
        if scope["sandbox_network"].get("mode", "none") == "scoped_egress":
            raise HTTPException(status_code=409,
                                detail="scoped_egress has no allowlist-enforcing proxy/firewall adapter")
        target_host, target_url = None, None
        if request.target is not None:
            try:
                target_host, target_url = _parse_scoped_target(request.target, scope)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            scope_preparer(scope, target_host, request.network_profile)
        except ScopeConfigurationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            state = controller.start(app_settings, request.model_copy(update={"target": target_host}), target_url)
        except (RuntimeError, SettingsError) as exc:
            status_code = 409 if controller.active() else 422
            raise HTTPException(status_code=status_code, detail=str(exc)) from exc
        LOGGER.info("Accepted run %s", state["run_id"])
        return state

    @app.post("/api/runs/stop")
    def stop_run() -> dict[str, Any]:
        """Request stop after the current bounded workflow cycle completes."""
        try:
            state = controller.stop()
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        LOGGER.warning("Stop requested for run %s", state["run_id"])
        return state

    @app.get("/api/reports")
    def list_reports() -> dict[str, Any]:
        """List Markdown and JSON reports contained in approved output folders."""
        report_roots = [(root / "workspace").resolve(), (root / "reports").resolve()]
        items: list[dict[str, Any]] = []
        for report_root in report_roots:
            if not report_root.is_dir():
                continue
            for candidate in report_root.iterdir():
                resolved = candidate.resolve()
                if (candidate.is_file() and candidate.suffix.lower() in {".md", ".json"}
                        and resolved.is_relative_to(report_root)):
                    items.append({"filename": candidate.name, "location": report_root.name,
                                  "size_bytes": candidate.stat().st_size,
                                  "modified_at": datetime.fromtimestamp(
                                      candidate.stat().st_mtime, timezone.utc).isoformat()})
        items.sort(key=lambda item: item["modified_at"], reverse=True)
        return {"reports": items}

    @app.get("/api/reports/{filename}")
    def get_report(filename: str) -> FileResponse:
        """Serve a report file by basename from workspace or reports only."""
        if Path(filename).name != filename or filename in {".", ".."}:
            raise HTTPException(status_code=400, detail="Only report basenames are accepted")
        if Path(filename).suffix.lower() not in {".md", ".json"}:
            raise HTTPException(status_code=404, detail="Report type not found")
        for report_root in ((root / "workspace").resolve(), (root / "reports").resolve()):
            candidate = (report_root / filename).resolve()
            if candidate.is_file() and candidate.is_relative_to(report_root):
                media_type = "application/json" if candidate.suffix.lower() == ".json" else "text/markdown"
                return FileResponse(candidate, media_type=media_type, filename=filename)
        raise HTTPException(status_code=404, detail="Report not found")

    @app.get("/api/memory/summary")
    def memory_summary() -> dict[str, Any]:
        """Return graph counts and the latest stored actions and findings."""
        path = database_path()
        if str(app_settings.database_path) != ":memory:" and not path.is_file():
            return {"asset_count": 0, "action_count": 0, "finding_count": 0,
                    "assets": [], "actions": [], "findings": []}
        try:
            with SQLiteStorage(app_settings.database_path if str(app_settings.database_path) == ":memory:" else path) as storage:
                assets = storage.list_assets()
                actions = storage.list_action_logs()
                findings = storage.list_findings()
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=500, detail=f"Unable to read memory database: {exc}") from exc
        return {
            "asset_count": len(assets), "action_count": len(actions), "finding_count": len(findings),
            "assets": assets[-20:][::-1],
            "actions": actions[-20:][::-1],
            "findings": [finding for finding in findings[::-1] if finding.get("status") == "verified"][:20],
        }

    @app.websocket("/ws/logs")
    async def websocket_logs(websocket: WebSocket) -> None:
        """Stream application log messages to one browser client."""
        origin = websocket.headers.get("origin")
        host = websocket.headers.get("host", "").lower()
        if origin:
            parsed_origin = urlsplit(origin)
            if parsed_origin.scheme not in {"http", "https"} or parsed_origin.netloc.lower() != host:
                await websocket.close(code=1008)
                return
        await websocket.accept()
        channel = logs.subscribe(asyncio.get_running_loop())
        try:
            await websocket.send_json({"type": "connected", "message": "Log stream connected"})
            while True:
                message = await channel.get()
                await websocket.send_json({"type": "log", "message": message})
        except WebSocketDisconnect:
            pass
        finally:
            logs.unsubscribe(channel)

    return app


def _probe_docker() -> dict[str, Any]:
    """Check Docker daemon availability without raising into the status route."""
    try:
        result = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                                capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "version": None, "error": str(exc)[:300]}
    if result.returncode != 0:
        return {"available": False, "version": None,
                "error": (result.stderr or "Docker daemon unavailable")[-300:]}
    return {"available": True, "version": (result.stdout or "").strip()[:100], "error": None}
