"""CLI entry point for validated ARTEX-Lite assessment runs."""

import argparse
import copy
import ipaddress
import logging
import re
import shutil
import sys
import threading
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable, Sequence

import yaml
from config.settings import PROVIDER_DEFAULT_BASE_URLS, Settings, SettingsError
from src.agents.graph_workflow import build_workflow
from src.agents.planner import Planner
from src.agents.state import ActionStatus, IntentStatus
from src.agents.worker import Worker
from src.agents.exploration_state import AlreadyExplored
from src.harness.guardrails import ScopeConfigurationError, _target_matches, load_scope
from src.harness.sandbox_manager import SandboxManager
from src.memory.asset_graph import AssetGraph
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage
from src.reporting.report_generator import export_report
from src.telemetry import RunMetrics

LOGGER = logging.getLogger("artex_lite")


def initialize_project(root: str | Path, *, force: bool = False) -> list[Path]:
    """Create onboarding directories and starter files without implicit overwrite.

    Args:
        root: Project directory where ``.env.example`` and ``config/`` live.
        force: Replace existing generated `.env` and `config/scope.yaml` files.

    Returns:
        Paths that were created or replaced. Existing files are preserved unless
        ``force`` is true; workspace and reports directories are always ensured.

    Raises:
        FileNotFoundError: If `.env.example` is missing.

    Example:
        ``changed = initialize_project(Path.cwd())``
    """
    project_root = Path(root).expanduser().resolve()
    for directory in (project_root / "workspace", project_root / "reports", project_root / "config"):
        directory.mkdir(parents=True, exist_ok=True)
    env_example = project_root / ".env.example"
    if not env_example.is_file():
        raise FileNotFoundError(f"Cannot initialize project: {env_example} is missing")
    env_path = project_root / ".env"
    scope_path = project_root / "config" / "scope.yaml"
    changed: list[Path] = []
    if force or not env_path.exists():
        shutil.copyfile(env_example, env_path)
        changed.append(env_path)
    if force or not scope_path.exists():
        today = date.today()
        scope = {
            "version": 1,
            "engagement": {
                "name": "local-juice-shop-lab",
                "authorized_by": "replace-with-authorizing-party",
                "authorization_ref": "docs/lab-authorization.pdf",
                "start_date": today.isoformat(),
                "end_date": (today + timedelta(days=30)).isoformat(),
            },
            "targets": {
                "allowed": [{"type": "domain", "value": "juice-shop"}],
                "denied": [],
            },
            "actions": {
                "allowed": ["recon", "scan", "enum", "verify"],
                "denied": ["exploit_execute", "dos", "data_exfiltration", "credential_bruteforce_live"],
            },
            "http_policy": {"allowed_methods": ["GET", "HEAD", "OPTIONS"],
                            "follow_redirects": True, "max_redirects": 3},
            "rate_limits": {"requests_per_second": 2, "max_concurrent_connections": 5},
            "sandbox_network": {
                "mode": "internal_lab", "lab_network_name": "artex-lab",
                "lab_target_services": ["juice-shop"], "egress_allowlist": [],
                "deny_host_network": True,
            },
            "escalation": {"on_circuit_breaker_trip": "pause_and_notify",
                           "notify_channel": "human-review"},
        }
        scope_path.write_text(yaml.safe_dump(scope, sort_keys=False), encoding="utf-8")
        changed.append(scope_path)
    return changed


def seed_asset_graph_from_scope(scope: dict[str, Any], asset_graph: AssetGraph) -> list[str]:
    """Create or reuse one seed asset node for every allowed scope target.

    Args:
        scope: Previously validated scope mapping.
        asset_graph: Asset Graph to populate.

    Returns:
        Asset ids in the same order as ``targets.allowed``.

    Example:
        ``ids = seed_asset_graph_from_scope(scope, asset_graph)``
    """
    asset_ids: list[str] = []
    for target in scope["targets"]["allowed"]:
        asset_ids.append(asset_graph.upsert_node(
            node_type="seed_target",
            value=target["value"],
            metadata={"source": "scope.yaml", "target_type": target["type"]},
        ))
    return asset_ids


def prepare_run_scope(scope: dict[str, Any], target_filter: str | None = None,
                      network_profile: str | None = None) -> dict[str, Any]:
    """Apply only explicitly requested, scope-narrowing controls to a run copy.

    Args:
        scope: Fully validated active engagement scope.
        target_filter: Optional single hostname/IP. It must be allowed and not
            denied by the active rules.
        network_profile: Optional runtime profile. The only supported change is
            narrowing an internal lab to `none`; widening requires a scope edit.

    Returns:
        A deep-copied scope narrowed for the run, leaving the YAML unchanged.

    Raises:
        ScopeConfigurationError: If a target is outside/denied or the requested
            network profile broadens scope.
    """
    result = copy.deepcopy(scope)
    if target_filter is not None:
        candidate = target_filter.strip().lower().rstrip(".")
        if (not candidate or candidate != target_filter.lower().rstrip(".")
                or any(char in candidate for char in "/@?#* \t\r\n")):
            raise ScopeConfigurationError("target must be a plain hostname or IP address")
        try:
            ipaddress.ip_address(candidate)
            target_type = "ip"
        except ValueError:
            labels = candidate.split(".")
            if any(not label or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels):
                raise ScopeConfigurationError("target must be a plain hostname or IP address")
            target_type = "domain"
        if any(_target_matches(candidate, denied) for denied in result["targets"]["denied"]):
            raise ScopeConfigurationError("target is explicitly denied by scope")
        if not any(_target_matches(candidate, allowed) for allowed in result["targets"]["allowed"]):
            raise ScopeConfigurationError("target is outside targets.allowed")
        result["targets"]["allowed"] = [{"type": target_type, "value": candidate}]
    if network_profile is not None:
        current = result["sandbox_network"].get("mode", "none")
        if network_profile == "scoped_egress":
            raise ScopeConfigurationError(
                "scoped_egress requires a verified allowlist-enforcing proxy/firewall runtime")
        if network_profile == current:
            return result
        if network_profile == "none" and current == "internal_lab":
            result["sandbox_network"].update({
                "mode": "none", "lab_network_name": None, "lab_target_services": [],
                "egress_allowlist": [], "deny_host_network": True,
            })
        else:
            raise ScopeConfigurationError(
                "requested network profile would widen scope; update and validate config/scope.yaml first")
    return result


def create_chat_model(settings: Settings, role: str) -> Any:
    """Build one provider chat model using the selected role configuration.

    Role-specific settings (``PLANNER_*`` or ``WORKER_*``) override the global
    LLM configuration for provider, model, API key, and base URL. Unset role
    values fall back to the global configuration. OpenRouter and Ollama use the
    OpenAI-compatible client with their preset base URLs when no explicit URL
    is configured, and Ollama accepts a placeholder API key. Planner models
    also receive ``PLANNER_MAX_TOKENS`` and ``PLANNER_TIMEOUT_SECONDS`` bounds
    so one cycle cannot produce runaway output or hang indefinitely.

    Args:
        settings: Loaded settings containing global and per-role credentials.
        role: Either ``planner`` or ``worker``.

    Returns:
        A LangChain chat model exposing ``invoke``.

    Raises:
        SettingsError: If model, provider, or matching API key is absent.
        RuntimeError: If the selected provider integration is not installed.
    """
    provider, model, api_key = settings.model_config(role)
    planner_limits: dict[str, Any] = {}
    if role.lower() == "planner":
        planner_limits = {
            "max_tokens": settings.planner_max_tokens,
            "timeout": settings.planner_timeout_seconds,
        }
    base_url = (settings.base_url_for(role) or "").strip()
    try:
        if provider in {"openai", "openrouter", "ollama"}:
            from langchain_openai import ChatOpenAI
            kwargs: dict[str, Any] = {
                "model": model, "api_key": api_key, "temperature": 0, **planner_limits,
            }
            if provider == "openai":
                effective_base_url = base_url
            else:
                effective_base_url = base_url or PROVIDER_DEFAULT_BASE_URLS[provider]
            if effective_base_url:
                kwargs["base_url"] = effective_base_url
            return ChatOpenAI(**kwargs)
        if provider == "anthropic":
            from langchain_anthropic import ChatAnthropic
            kwargs = {"model": model, "api_key": api_key, "temperature": 0, **planner_limits}
            if base_url:
                kwargs["base_url"] = base_url
            return ChatAnthropic(**kwargs)
        if provider == "google_genai":
            from langchain_google_genai import ChatGoogleGenerativeAI
            google_limits = dict(planner_limits)
            if "max_tokens" in google_limits:
                google_limits["max_output_tokens"] = google_limits.pop("max_tokens")
            kwargs = {"model": model, "google_api_key": api_key, "temperature": 0, **google_limits}
            if base_url:
                endpoint = base_url.split("://", 1)[-1].rstrip("/")
                kwargs["client_options"] = {"api_endpoint": endpoint}
            return ChatGoogleGenerativeAI(**kwargs)
    except ImportError as exc:
        raise RuntimeError(f"The {provider} provider integration is not installed") from exc
    raise SettingsError(f"Unsupported provider: {provider}")


def _run_application(
    settings: Settings,
    *,
    metrics: RunMetrics,
    dry_run: bool = False,
    max_iterations: int | None = None,
    stop_event: threading.Event | None = None,
    target_filter: str | None = None,
    network_profile: str | None = None,
    llm_factory: Callable[[Settings, str], Any] = create_chat_model,
    workflow_builder: Callable[..., Any] = build_workflow,
    storage_factory: Callable[..., SQLiteStorage] = SQLiteStorage,
    sandbox_factory: Callable[..., SandboxManager] = SandboxManager,
    task: str | None = None,
    target_url: str | None = None,
) -> int:
    """Validate startup, seed memory, and run bounded Planner/Worker cycles.

    Scope validation occurs before opening SQLite, seeding assets, constructing
    models, or launching Docker. Dry-run validates scope and seeds the graph,
    but does not construct or invoke LLMs, workers, or sandbox containers.
    A supplied stop event is checked between complete orchestration cycles.

    Args:
        settings: Validated settings loaded from environment and dotenv.
        dry_run: If true, stop after validated seed node initialization.
        max_iterations: Optional override for the configured cycle limit.
        llm_factory: Injectable factory, called separately for Planner/Worker.
        workflow_builder: Injectable graph builder.
        storage_factory: Injectable SQLite storage constructor.
        sandbox_factory: Injectable SandboxManager constructor.

    Returns:
        Process-style exit code: 0 for a completed or dry run, 2 for startup/runtime
        configuration failure, and 1 for an orchestration failure.
    """
    try:
        scope_path = Path(settings.scope_path).resolve()
        scope = load_scope(scope_path)
    except (ScopeConfigurationError, OSError, ValueError) as exc:
        LOGGER.error("Startup rejected: %s", exc)
        return 2
    if scope["sandbox_network"].get("mode", "none") == "scoped_egress":
        LOGGER.error(
            "Startup rejected: scoped_egress requires an allowlist-enforcing proxy/firewall adapter; "
            "this build has no adapter and will not use a plain Docker bridge")
        return 2
    try:
        scope = prepare_run_scope(scope, target_filter, network_profile)
    except ScopeConfigurationError as exc:
        LOGGER.error("Run rejected: %s", exc)
        return 2

    iteration_limit = max_iterations if max_iterations is not None else settings.max_iterations
    if not 1 <= iteration_limit <= 1_000:
        LOGGER.error("max_iterations must be between 1 and 1000")
        return 2

    storage: SQLiteStorage | None = None
    try:
        database_path = Path(settings.database_path)
        if not database_path.is_absolute():
            database_path = Path.cwd() / database_path
        storage = storage_factory(database_path)
        metrics.storage_ready = True
        asset_graph = AssetGraph(storage)
        exploration_graph = ExplorationGraph(storage, run_id=metrics.run_id)
        seed_ids = seed_asset_graph_from_scope(scope, asset_graph)
        LOGGER.info("Validated scope and initialized %d seed target(s)", len(seed_ids))

        if dry_run:
            LOGGER.info("Dry run complete; LLM and sandbox were not initialized")
            return 0

        sandbox = sandbox_factory(image=settings.sandbox_image,
                                 max_output_chars=settings.max_output_chars,
                                 host_tools_sdk_path=settings.host_tools_sdk_path)
        planner_llm = llm_factory(settings, "planner")
        worker_llm = llm_factory(settings, "worker")
        already_explored = AlreadyExplored()
        planner = Planner(planner_llm, asset_graph, exploration_graph, scope,
                          initial_objective=task, target_url=target_url, metrics=metrics,
                          already_explored=already_explored,
                          timeout_seconds=settings.planner_timeout_seconds)
        fatal_event = threading.Event()

        def worker_factory(_: Any) -> Worker:
            """Create a configured Worker sharing run-level resources."""
            return Worker(worker_llm, asset_graph, exploration_graph, sandbox, scope,
                          timeout_seconds=settings.sandbox_timeout_seconds,
                          max_retries=settings.max_retries,
                          max_output_chars=settings.max_output_chars, fatal_event=fatal_event, metrics=metrics)

        workflow = workflow_builder(planner, worker_factory)
        successful_actions = 0
        unsuccessful_actions = 0
        failed_intents = 0
        skipped_intents = 0
        consecutive_skipped_cycles = 0
        for cycle in range(1, iteration_limit + 1):
            if stop_event is not None and stop_event.is_set():
                LOGGER.info("Stop requested before cycle %d", cycle)
                break
            metrics.start_cycle(cycle)
            try:
                state = workflow.invoke({"worker_results": []})
            finally:
                metrics.end_cycle()
            intents = state.get("intents", [])
            results = state.get("worker_results", [])
            cycle_targets: list[str] = []
            for result in results:
                intent = result.intent
                cycle_targets.append(intent.target_asset_id)
                # Record final outcome so the Planner can pre-flight deduplicate
                # against already-succeeded or duplicate-skipped Intents next cycle.
                if already_explored is not None:
                    already_explored.record_intent(intent, asset_graph, status=intent.status.value)
                for action in result.actions:
                    if action.status == ActionStatus.SUCCESS:
                        successful_actions += 1
                        if already_explored is not None:
                            already_explored.record_successful_action(action, intent, asset_graph)
                    else:
                        unsuccessful_actions += 1
                if intent.status in {IntentStatus.FAILED, IntentStatus.BLOCKED}:
                    failed_intents += 1
                elif intent.status is IntentStatus.SKIPPED:
                    skipped_intents += 1
                # Track consecutive duplicate-script skips per vector for exhaustion;
                # any other outcome resets that vector's skip streak.
                if already_explored is not None:
                    reason = (result.reason or "").casefold()
                    vector = AlreadyExplored.categorize_vector(intent)
                    if intent.status is IntentStatus.SKIPPED and (
                            "already run" in reason or "duplicate script" in reason):
                        newly_exhausted = already_explored.note_vector_skip(
                            intent.target_asset_id, vector)
                        if newly_exhausted:
                            LOGGER.warning("Vector %s exhausted for target %s "
                                           "(duplicate-script skips)", vector,
                                           intent.target_asset_id)
                    else:
                        already_explored.note_vector_progress(intent.target_asset_id, vector)
            all_intents_skipped = bool(results) and all(
                result.intent.status is IntentStatus.SKIPPED for result in results)
            consecutive_skipped_cycles = consecutive_skipped_cycles + 1 if all_intents_skipped else 0
            if fatal_event.is_set() or any(result.fatal_error for result in results):
                fatal_event.set()
                LOGGER.error("Run stopped by circuit breaker: RuntimeError:sandbox.network_state")
                break
            # Clean finish when every vector is exhausted for the active target(s)
            # (nothing left to explore) vs. pivoting to remaining vectors.
            active_targets = list(dict.fromkeys(seed_ids + cycle_targets))
            if (already_explored is not None
                    and already_explored.all_vectors_exhausted(active_targets)):
                LOGGER.info("Clean finish: all vectors exhausted for active target(s)")
                break
            if consecutive_skipped_cycles >= 2:
                LOGGER.warning("Stopping after %d consecutive cycles with only duplicate-script skips",
                               consecutive_skipped_cycles)
                break
            LOGGER.info("Cycle %d/%d completed with %d Intent(s)", cycle, iteration_limit, len(intents))
            if not intents:
                break
        if fatal_event.is_set():
            return 1
        if successful_actions == 0 and (unsuccessful_actions or failed_intents or skipped_intents):
            LOGGER.error(
                "Run failed: no successful actions (%d unsuccessful actions, %d failed intents, %d skipped intents)",
                unsuccessful_actions, failed_intents, skipped_intents)
            return 1
        return 0
    except Exception:
        LOGGER.exception("Orchestration failed")
        return 1
    finally:
        if storage is not None:
            storage.close()


def run_application(
    settings: Settings, *, dry_run: bool = False, max_iterations: int | None = None,
    export_report_path: str | Path | None = None, stop_event: threading.Event | None = None,
    target_filter: str | None = None, network_profile: str | None = None,
    llm_factory: Callable[[Settings, str], Any] = create_chat_model,
    workflow_builder: Callable[..., Any] = build_workflow,
    storage_factory: Callable[..., SQLiteStorage] = SQLiteStorage,
    sandbox_factory: Callable[..., SandboxManager] = SandboxManager,
    task: str | None = None, target_url: str | None = None, metrics: RunMetrics | None = None,
) -> int:
    """Run orchestration and persist final timing and token totals when storage was opened."""
    metrics = metrics or RunMetrics()
    try:
        code = _run_application(settings, metrics=metrics, dry_run=dry_run, max_iterations=max_iterations,
                                stop_event=stop_event, target_filter=target_filter, network_profile=network_profile,
                                llm_factory=llm_factory, workflow_builder=workflow_builder,
                                storage_factory=storage_factory, sandbox_factory=sandbox_factory,
                                task=task, target_url=target_url)
    except Exception:
        LOGGER.exception("Run failed before orchestration completed")
        code = 1
    status = "failed" if code else ("stopped" if stop_event is not None and stop_event.is_set() else "completed")
    metrics.finish(status)
    if metrics.storage_ready:
        try:
            path = Path(settings.database_path)
            if not path.is_absolute():
                path = Path.cwd() / path
            with SQLiteStorage(path) as storage:
                storage.save_run_metrics(metrics.snapshot())
                if export_report_path is not None:
                    paths = export_report(AssetGraph(storage), ExplorationGraph(storage), storage, export_report_path)
                    LOGGER.info("Exported reports to %s and %s", *paths)
        except Exception:
            LOGGER.exception("Unable to persist run metrics or export report")
            metrics.finish("failed")
            try:
                with SQLiteStorage(path) as storage:
                    storage.save_run_metrics(metrics.snapshot())
            except Exception:
                LOGGER.exception("Unable to persist failed run metrics")
            return 1
    return code


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI parser for ARTEX-Lite startup and cycle controls."""
    parser = argparse.ArgumentParser(description="Authorized ARTEX-Lite assessment runner")
    parser.add_argument("--scope", help="scope YAML path (default: SCOPE_PATH or config/scope.yaml)")
    parser.add_argument("--init", action="store_true",
                        help="create workspace/reports and missing .env and local-lab scope templates")
    parser.add_argument("--force", action="store_true",
                        help="with --init, replace existing .env and config/scope.yaml templates")
    parser.add_argument("--database", help="SQLite database path (default: DATABASE_PATH)")
    parser.add_argument("--max-iterations", type=int, help="maximum Planner/Worker cycles")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate scope and create seed nodes without LLM or sandbox work")
    parser.add_argument("--export-report", nargs="?", const="reports/artex-report",
                        metavar="BASE_PATH", help="export Markdown and JSON reports (optional base path)")
    parser.add_argument("--verbose", action="store_true", help="enable informational logs")
    parser.add_argument("--gui", action="store_true", help="serve the local FastAPI dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="GUI bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8_000, help="GUI port (default: 8000)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, load settings, and run the application."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if args.force and not args.init:
        parser.error("--force is only valid together with --init")
    if args.init:
        try:
            changed = initialize_project(Path.cwd(), force=args.force)
        except OSError as exc:
            LOGGER.error("Initialization failed: %s", exc)
            return 2
        for path in changed:
            LOGGER.info("Initialized %s", path)
        print("Project initialized. Review .env and config/scope.yaml before running.")
        return 0
    if not 1 <= args.port <= 65_535:
        parser.error("--port must be between 1 and 65535")
    try:
        settings = Settings.from_env()
    except SettingsError as exc:
        LOGGER.error("Invalid settings: %s", exc)
        return 2
    if args.scope:
        settings = _settings_override(settings, scope_path=args.scope)
    if args.database:
        settings = _settings_override(settings, database_path=args.database)
    if args.gui:
        if args.dry_run:
            parser.error("--dry-run is a CLI run option; use the dashboard's dry-run control with --gui")
        try:
            import uvicorn
            from src.web.api import create_app
        except ImportError as exc:
            LOGGER.error("GUI dependencies are unavailable: %s", exc)
            return 2
        uvicorn.run(create_app(settings=settings, project_root=Path.cwd(),
                               run_func=run_application, scope_preparer=prepare_run_scope),
                    host=args.host, port=args.port)
        return 0
    return run_application(settings, dry_run=args.dry_run,
                           max_iterations=args.max_iterations,
                           export_report_path=args.export_report)


def _settings_override(settings: Settings, **updates: Any) -> Settings:
    """Copy immutable settings while applying CLI overrides."""
    from dataclasses import replace
    return replace(settings, **updates)


if __name__ == "__main__":
    sys.exit(main())
