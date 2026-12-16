"""Bound sandbox output and derive deterministic error signatures."""

import re
from typing import Any, Sequence

MAX_OUTPUT_CHARS = 2_000


def truncate_output(output: str | None, limit: int = MAX_OUTPUT_CHARS) -> str:
    """Keep at most the last ``limit`` characters of sandbox output."""
    if limit < 0:
        raise ValueError("limit must be non-negative")
    return (output or "")[-limit:] if limit else ""


def parse_outputs(stdout: str | None, stderr: str | None,
                  limit: int = MAX_OUTPUT_CHARS) -> tuple[str, str]:
    """Return stdout and stderr clipped to their last ``limit`` characters.

    The configured limit may lower the repository maximum of 2,000 characters,
    but cannot raise it.
    """
    if not 0 <= limit <= MAX_OUTPUT_CHARS:
        raise ValueError(f"limit must be between 0 and {MAX_OUTPUT_CHARS}")
    return truncate_output(stdout, limit), truncate_output(stderr, limit)


def error_signature(
    exception: BaseException | str | None = None,
    tool_name: str | None = None,
    *,
    command: str | Sequence[str] | None = None,
    exit_code: int | None = None,
    stderr: str | None = None,
) -> str | None:
    """Create a stable signature for Python exceptions or common CLI failures."""
    if isinstance(exception, BaseException):
        name = tool_name or "unknown_tool"
        return f"{type(exception).__name__}:{name}"
    if command is not None and exit_code is not None and exit_code != 0:
        command_parts = command.split() if isinstance(command, str) else list(command)
        if not command_parts:
            command_parts = ["cli"]
        normalized = re.sub(r"[^A-Za-z0-9]+", "", command_parts[0]).capitalize() or "Cli"
        return f"{normalized}ExitError:{exit_code}"
    if isinstance(exception, str) and tool_name:
        return f"{exception}:{tool_name}"
    if stderr:
        text = stderr.lower()
        if "timed out" in text or "timeout" in text:
            return f"ConnectionTimeout:{tool_name or 'cli'}"
        if "connection refused" in text:
            return f"ConnectionRefused:{tool_name or 'cli'}"
    return None


def parse_execution_result(result: Any) -> dict[str, Any]:
    """Extract truncated streams and a deterministic signature from a process result."""
    stdout, stderr = parse_outputs(getattr(result, "stdout", ""), getattr(result, "stderr", ""))
    code = getattr(result, "returncode", 0)
    return {"stdout_truncated": stdout, "stderr_truncated": stderr,
            "error_signature": error_signature(command=getattr(result, "args", None),
                                                exit_code=code, stderr=stderr) if code else None}
