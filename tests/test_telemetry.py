"""Usage metadata normalization and run timing tests."""

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from src.telemetry import RunMetrics, invoke_with_usage, token_usage


@pytest.mark.parametrize(("response", "expected"), [
    (SimpleNamespace(usage_metadata={"input_tokens": 10, "output_tokens": 4, "total_tokens": 14}),
     {"input_tokens": 10, "output_tokens": 4, "total_tokens": 14}),
    (SimpleNamespace(response_metadata={"token_usage": {"prompt_tokens": 7, "completion_tokens": 3}}),
     {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}),
    (SimpleNamespace(usage_metadata=SimpleNamespace(prompt_token_count=5, candidates_token_count=2,
                                                    total_token_count=9)),
     {"input_tokens": 5, "output_tokens": 2, "total_tokens": 9}),
    (SimpleNamespace(usage_metadata=None, response_metadata={"usage_metadata": {
        "prompt_token_count": 11, "candidates_token_count": 4, "total_token_count": 18}}),
     {"input_tokens": 11, "output_tokens": 4, "total_tokens": 18}),
    (SimpleNamespace(usage_metadata={"input_tokens": 12}, response_metadata={"usage_metadata": {
        "prompt_token_count": 11, "candidates_token_count": 4, "total_token_count": 19}}),
     {"input_tokens": 12, "output_tokens": 4, "total_tokens": 19}),
    ({"usage_metadata": {}, "response_metadata": {"usage_metadata": {
        "prompt_token_count": 0, "candidates_token_count": 2, "total_token_count": 2}}},
     {"input_tokens": 0, "output_tokens": 2, "total_tokens": 2}),
    ("plain response", None),
    (SimpleNamespace(usage_metadata={"input_tokens": -1, "output_tokens": True}), None),
])
def test_provider_usage_normalization(response, expected) -> None:
    assert token_usage(response) == expected


def test_parallel_calls_cycles_and_failed_calls_are_counted() -> None:
    metrics = RunMetrics("test-run")
    response = SimpleNamespace(usage_metadata={"input_tokens": 2, "output_tokens": 3})
    metrics.start_cycle(1)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: invoke_with_usage(lambda prompt: response, "prompt", "worker", metrics), range(20)))

    def fail(prompt):
        raise RuntimeError("provider unavailable")

    with pytest.raises(RuntimeError):
        invoke_with_usage(fail, "prompt", "planner", metrics)
    metrics.end_cycle()
    metrics.finish("failed")
    snapshot = metrics.snapshot()
    assert snapshot["status"] == "failed" and snapshot["duration_seconds"] >= 0
    assert (snapshot["input_tokens"], snapshot["output_tokens"], snapshot["total_tokens"]) == (40, 60, 100)
    assert snapshot["llm_calls"] == 21 and snapshot["incomplete_usage_calls"] == 1
    assert snapshot["cycles"][0]["total_tokens"] == 100
    assert snapshot["cycles"][0]["duration_seconds"] >= 0
