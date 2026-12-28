"""Thread-safe LLM usage and execution timing for one orchestration run."""

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

LOGGER = logging.getLogger("artex_lite.telemetry")


def _mapping(value: Any) -> dict[str, Any]:
    """Read provider metadata from a mapping or an object with token fields."""
    if isinstance(value, dict):
        return value
    names = ("input_tokens", "output_tokens", "total_tokens", "prompt_tokens", "completion_tokens",
             "prompt_token_count", "candidates_token_count", "total_token_count")
    return {name: getattr(value, name) for name in names if hasattr(value, name)}


def token_usage(response: Any) -> dict[str, int] | None:
    """Normalize usage, filling missing fields from provider metadata when available."""
    candidates = [getattr(response, "usage_metadata", None)]
    metadata = getattr(response, "response_metadata", None)
    if isinstance(response, dict):
        candidates.append(response.get("usage_metadata"))
        metadata = response.get("response_metadata")
    if isinstance(metadata, dict):
        candidates.extend(metadata.get(key) for key in ("usage_metadata", "token_usage", "usage"))
    if isinstance(response, dict):
        candidates.extend(response.get(key) for key in ("usage", "token_usage"))
    aliases = {"input_tokens": ("input_tokens", "prompt_tokens", "prompt_token_count"),
               "output_tokens": ("output_tokens", "completion_tokens", "candidates_token_count"),
               "total_tokens": ("total_tokens", "total_token_count")}
    usage: dict[str, int] = {}
    for candidate in candidates:
        data = _mapping(candidate)
        for name, keys in aliases.items():
            if name in usage:
                continue
            for key in keys:
                count = data.get(key)
                if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                    usage[name] = count
                    break
    if "input_tokens" in usage and "output_tokens" in usage:
        usage.setdefault("total_tokens", usage["input_tokens"] + usage["output_tokens"])
    return usage or None


class RunMetrics:
    """Collect one run's calls and cycle timings across parallel Workers."""

    def __init__(self, run_id: str | None = None) -> None:
        self.run_id = run_id or str(uuid4())
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._start = time.monotonic()
        self._lock = threading.RLock()
        self._duration: float | None = None
        self._status = "running"
        self._cycle: int | None = None
        self._cycle_start = 0.0
        self._cycles: list[dict[str, Any]] = []
        self._calls: list[dict[str, Any]] = []
        self.storage_ready = False

    def start_cycle(self, cycle: int) -> None:
        """Begin timing a cycle before invoking its workflow."""
        with self._lock:
            self._cycle, self._cycle_start = cycle, time.monotonic()

    def record_call(self, role: str, duration: float, response: Any) -> None:
        """Record one LLM call, including calls with unavailable usage metadata."""
        usage = token_usage(response)
        with self._lock:
            self._calls.append({"role": role, "cycle": self._cycle, "duration_seconds": round(duration, 6),
                                "usage": usage})

    @staticmethod
    def _totals(calls: list[dict[str, Any]]) -> dict[str, int]:
        totals = {key: sum((call["usage"] or {}).get(key, 0) for call in calls)
                  for key in ("input_tokens", "output_tokens", "total_tokens")}
        return {**totals, "llm_calls": len(calls),
                "incomplete_usage_calls": sum(not call["usage"] or not all(
                    key in call["usage"] for key in totals) for call in calls)}

    def end_cycle(self) -> None:
        """Finish the current cycle and log its usage and wall duration."""
        with self._lock:
            cycle = self._cycle
            record = {"cycle": cycle, "duration_seconds": round(time.monotonic() - self._cycle_start, 6),
                      **self._totals([call for call in self._calls if call["cycle"] == cycle])}
            self._cycles.append(record)
            self._cycle = None
        LOGGER.info("Cycle %s duration=%.3fs input_tokens=%d output_tokens=%d total_tokens=%d incomplete_usage_calls=%d",
                    cycle, record["duration_seconds"], record["input_tokens"], record["output_tokens"],
                    record["total_tokens"], record["incomplete_usage_calls"])

    def finish(self, status: str) -> None:
        """Finalize once and log totals for the entire run."""
        with self._lock:
            if self._duration is not None:
                if status == "failed":
                    self._status = status
                return
            self._duration = round(time.monotonic() - self._start, 6)
            self._status = status
            totals = self._totals(self._calls)
        LOGGER.info("Run %s status=%s duration=%.3fs input_tokens=%d output_tokens=%d total_tokens=%d incomplete_usage_calls=%d",
                    self.run_id, status, self._duration, totals["input_tokens"], totals["output_tokens"],
                    totals["total_tokens"], totals["incomplete_usage_calls"])

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-ready copy of run totals, cycle summaries and calls."""
        with self._lock:
            return {"run_id": self.run_id, "started_at": self.started_at, "status": self._status,
                    "duration_seconds": self._duration if self._duration is not None else round(time.monotonic() - self._start, 6),
                    **self._totals(self._calls), "cycles": [dict(cycle) for cycle in self._cycles],
                    "calls": [{**call, "usage": dict(call["usage"]) if call["usage"] else None} for call in self._calls]}


def _call_llm(llm: Any, prompt: str) -> Any:
    """Call one injected Runnable or callable model."""
    return llm.invoke(prompt) if hasattr(llm, "invoke") else llm(prompt)


def _invoke_with_timeout(llm: Any, prompt: str, timeout_seconds: float) -> Any:
    """Run one blocking LLM call in a daemon thread and abandon it on timeout."""
    outcome: dict[str, Any] = {}
    finished = threading.Event()

    def call() -> None:
        try:
            outcome["response"] = _call_llm(llm, prompt)
        except BaseException as exc:  # re-raised in the caller's thread
            outcome["error"] = exc
        finally:
            finished.set()

    thread = threading.Thread(target=call, name="artex-llm-call", daemon=True)
    thread.start()
    if not finished.wait(timeout_seconds):
        raise TimeoutError(f"LLM call exceeded timeout of {timeout_seconds:g} seconds")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("response")


def invoke_with_usage(llm: Any, prompt: str, role: str, metrics: RunMetrics | None,
                      *, timeout_seconds: float | None = None) -> Any:
    """Invoke a model and record usage and elapsed time even when the call fails.

    When ``timeout_seconds`` is provided, the call is bounded by a hard
    wall-clock timeout in addition to any provider HTTP timeout.
    """
    if timeout_seconds is not None and timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    start = time.monotonic()
    response = None
    try:
        response = (_call_llm(llm, prompt) if timeout_seconds is None
                    else _invoke_with_timeout(llm, prompt, float(timeout_seconds)))
        return response
    finally:
        if metrics is not None:
            metrics.record_call(role, time.monotonic() - start, response)
