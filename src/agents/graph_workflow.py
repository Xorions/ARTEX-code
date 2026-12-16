"""LangGraph fan-out workflow connecting the Planner to per-Intent Workers."""

import operator
from typing import Annotated, Any, Callable, TypedDict

from src.agents.state import Intent
from src.agents.worker import Worker, WorkerResult


class WorkflowState(TypedDict, total=False):
    """State shared by Planner and dynamically dispatched Worker nodes."""

    intents: list[Intent]
    active_intent: Intent
    worker_results: Annotated[list[WorkerResult], operator.add]


WorkerFactory = Callable[[Intent], Worker]


def build_workflow(planner: Any, worker_factory: WorkerFactory) -> Any:
    """Build and compile a LangGraph Planner→parallel Worker workflow.

    Args:
        planner: Object exposing ``plan() -> list[Intent]``.
        worker_factory: Callable that creates a Worker for each Intent.

    Returns:
        A compiled LangGraph runnable. Invoking it with an optional initial
        ``worker_results`` list returns the final state and WorkerResults.

    Raises:
        RuntimeError: If the project LangGraph dependency is not installed.

    Example:
        ``graph = build_workflow(planner, worker_factory)`` then
        ``state = graph.invoke({"worker_results": []})``.
    """
    try:
        from langgraph.graph import END, START, StateGraph
        from langgraph.types import Send
    except ImportError as exc:
        raise RuntimeError("Install project dependencies to use the LangGraph workflow") from exc

    def plan_node(_: WorkflowState) -> dict[str, list[Intent]]:
        """Populate workflow state with validated Planner Intents."""
        return {"intents": planner.plan()}

    def dispatch_workers(state: WorkflowState) -> list[Any] | str:
        """Fan out independent Intents as LangGraph Send messages."""
        intents = state.get("intents", [])
        if not intents:
            return END
        return [Send("worker", {"active_intent": intent}) for intent in intents]

    def worker_node(state: WorkflowState) -> dict[str, list[WorkerResult]]:
        """Run exactly one Worker for the Intent in this Send payload."""
        intent = state["active_intent"]
        return {"worker_results": [worker_factory(intent).run(intent)]}

    builder = StateGraph(WorkflowState)
    builder.add_node("planner", plan_node)
    builder.add_node("worker", worker_node)
    builder.add_edge(START, "planner")
    builder.add_conditional_edges("planner", dispatch_workers)
    builder.add_edge("worker", END)
    return builder.compile()


def run_workflow(planner: Any, worker_factory: WorkerFactory) -> dict[str, Any]:
    """Compile and invoke the LangGraph workflow once."""
    graph = build_workflow(planner, worker_factory)
    return graph.invoke({"worker_results": []})
