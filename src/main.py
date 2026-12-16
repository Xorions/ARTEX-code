"""CLI entry point for validated ARTEX-Lite assessment runs."""

import argparse
import logging
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from config.settings import Settings, SettingsError
from src.agents.graph_workflow import build_workflow
from src.agents.planner import Planner
from src.agents.worker import Worker
from src.harness.guardrails import ScopeConfigurationError, load_scope
from src.harness.sandbox_manager import SandboxManager
from src.memory.asset_graph import AssetGraph
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage
from src.reporting.report_generator import export_report

LOGGER = logging.getLogger("artex_lite")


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


def create_chat_model(settings: Settings, role: str) -> Any:
    """Build one provider chat model using the selected role configuration.

    Args:
        settings: Loaded global settings containing provider credentials.
        role: Either ``planner`` or ``worker``.

    Returns:
        A LangChain chat model exposing ``invoke``.

    Raises:
        SettingsError: If model, provider, or matching API key is absent.
        RuntimeError: If the selected provider integration is not installed.
    """
    provider, model, api_key = settings.model_config(role)
    try:
        if provider == "openai":
            from langchain_openai import ChatOpenAI
            return ChatOpenAI(model=model, api_key=api_key, temperature=0)
        if provider == "anthropic":
            from langchain_anthropic import ChatAnthropic
            return ChatAnthropic(model=model, api_key=api_key, temperature=0)
        if provider == "google_genai":
            from langchain_google_genai import ChatGoogleGenerativeAI
            return ChatGoogleGenerativeAI(model=model, google_api_key=api_key, temperature=0)
    except ImportError as exc:
        raise RuntimeError(f"The {provider} provider integration is not installed") from exc
    raise SettingsError(f"Unsupported provider: {provider}")


def run_application(
    settings: Settings,
    *,
    dry_run: bool = False,
    max_iterations: int | None = None,
    export_report_path: str | Path | None = None,
    llm_factory: Callable[[Settings, str], Any] = create_chat_model,
    workflow_builder: Callable[..., Any] = build_workflow,
    storage_factory: Callable[..., SQLiteStorage] = SQLiteStorage,
    sandbox_factory: Callable[..., SandboxManager] = SandboxManager,
) -> int:
    """Validate startup, seed memory, and run bounded Planner/Worker cycles.

    Scope validation occurs before opening SQLite, seeding assets, constructing
    models, or launching Docker. Dry-run validates scope and seeds the graph,
    but does not construct or invoke LLMs, workers, or sandbox containers.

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
        asset_graph = AssetGraph(storage)
        exploration_graph = ExplorationGraph(storage)
        seed_ids = seed_asset_graph_from_scope(scope, asset_graph)
        LOGGER.info("Validated scope and initialized %d seed target(s)", len(seed_ids))

        if dry_run:
            if export_report_path is not None:
                export_report(asset_graph, exploration_graph, storage, export_report_path)
            LOGGER.info("Dry run complete; LLM and sandbox were not initialized")
            return 0

        planner_llm = llm_factory(settings, "planner")
        worker_llm = llm_factory(settings, "worker")
        planner = Planner(planner_llm, asset_graph, exploration_graph, scope)
        sandbox = sandbox_factory(image=settings.sandbox_image,
                                 max_output_chars=settings.max_output_chars)

        def worker_factory(_: Any) -> Worker:
            """Create a configured Worker sharing run-level resources."""
            return Worker(worker_llm, asset_graph, exploration_graph, sandbox, scope,
                          timeout_seconds=settings.sandbox_timeout_seconds,
                          max_retries=settings.max_retries,
                          max_output_chars=settings.max_output_chars)

        workflow = workflow_builder(planner, worker_factory)
        for cycle in range(1, iteration_limit + 1):
            state = workflow.invoke({"worker_results": []})
            intents = state.get("intents", [])
            LOGGER.info("Cycle %d/%d completed with %d Intent(s)", cycle, iteration_limit, len(intents))
            if not intents:
                break
        if export_report_path is not None:
            markdown_path, json_path = export_report(asset_graph, exploration_graph, storage, export_report_path)
            LOGGER.info("Exported reports to %s and %s", markdown_path, json_path)
        return 0
    except Exception:
        LOGGER.exception("Orchestration failed")
        return 1
    finally:
        if storage is not None:
            storage.close()


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI parser for ARTEX-Lite startup and cycle controls."""
    parser = argparse.ArgumentParser(description="Authorized ARTEX-Lite assessment runner")
    parser.add_argument("--scope", help="scope YAML path (default: SCOPE_PATH or config/scope.yaml)")
    parser.add_argument("--database", help="SQLite database path (default: DATABASE_PATH)")
    parser.add_argument("--max-iterations", type=int, help="maximum Planner/Worker cycles")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate scope and create seed nodes without LLM or sandbox work")
    parser.add_argument("--export-report", nargs="?", const="reports/artex-report",
                        metavar="BASE_PATH", help="export Markdown and JSON reports (optional base path)")
    parser.add_argument("--verbose", action="store_true", help="enable informational logs")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, load settings, and run the application."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = Settings.from_env()
    except SettingsError as exc:
        LOGGER.error("Invalid settings: %s", exc)
        return 2
    if args.scope:
        settings = _settings_override(settings, scope_path=args.scope)
    if args.database:
        settings = _settings_override(settings, database_path=args.database)
    return run_application(settings, dry_run=args.dry_run,
                           max_iterations=args.max_iterations,
                           export_report_path=args.export_report)


def _settings_override(settings: Settings, **updates: Any) -> Settings:
    """Copy immutable settings while applying CLI overrides."""
    from dataclasses import replace
    return replace(settings, **updates)


if __name__ == "__main__":
    sys.exit(main())
