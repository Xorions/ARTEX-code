"""Export Asset Graph, Exploration Graph, and evidence-backed Findings."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.memory.asset_graph import AssetGraph, deduplicate_findings
from src.memory.exploration_graph import ExplorationGraph
from src.memory.storage import SQLiteStorage


def build_report(asset_graph: AssetGraph, exploration_graph: ExplorationGraph,
                 storage: SQLiteStorage) -> dict[str, Any]:
    """Build a JSON-serializable report snapshot from the memory layer.

    Args:
        asset_graph: Current Asset Graph snapshot.
        exploration_graph: Exploration history query interface.
        storage: Shared SQLite storage containing findings and action evidence.

    Returns:
        A dictionary with ``generated_at``, ``assets``, ``exploration``,
        ``findings``, and count summaries. Each Finding retains its source
        ActionLog id, severity, confidence, verification status, and data.
        The referenced ActionLog is embedded when it is present in storage.

    Example:
        ``report = build_report(asset_graph, exploration_graph, storage)``
    """
    action_logs = storage.list_action_logs()
    action_by_id = {entry["id"]: entry for entry in action_logs}
    findings = deduplicate_findings(storage.list_findings())
    enriched_findings = []
    for finding in findings:
        source_id = finding.get("source_action_log_id")
        finding_data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        candidate_action_ids = finding_data.get("action_ids", [source_id])
        if not isinstance(candidate_action_ids, list):
            candidate_action_ids = [source_id]
        source_action_log_ids = list(dict.fromkeys(
            action_id for action_id in candidate_action_ids
            if isinstance(action_id, str) and action_id in action_by_id
        ))
        raw_occurrence_count = finding_data.get("occurrence_count", len(source_action_log_ids) or 1)
        occurrence_count = (raw_occurrence_count if isinstance(raw_occurrence_count, int)
                            and not isinstance(raw_occurrence_count, bool) and raw_occurrence_count > 0
                            else len(source_action_log_ids) or 1)
        enriched_findings.append({
            **finding,
            "verification_status": finding.get("status"),
            "source_action_log": action_by_id.get(source_id),
            "source_action_log_valid": bool(source_id and source_id in action_by_id),
            "source_action_log_ids": source_action_log_ids,
            "source_action_logs": [action_by_id[action_id] for action_id in source_action_log_ids],
            "occurrence_count": occurrence_count,
        })
    severity_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    for finding in findings:
        severity = str(finding.get("severity", "unknown"))
        status = str(finding.get("status", "unknown"))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        status_counts[status] = status_counts.get(status, 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run": storage.latest_run_metrics(),
        "assets": asset_graph.snapshot(),
        "exploration": {
            "summary": exploration_graph.summary(),
            "actions": action_logs,
        },
        "findings": enriched_findings,
        "summary": {
            "asset_count": len(asset_graph.graph.nodes),
            "asset_edge_count": len(asset_graph.graph.edges),
            "action_count": len(action_logs),
            "finding_count": len(findings),
            "finding_severity_counts": severity_counts,
            "finding_status_counts": status_counts,
        },
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render a report snapshot as Markdown with untrusted values fenced.

    Args:
        report: Mapping returned by ``build_report``.

    Returns:
        Markdown text containing asset, action, and Finding summaries.
    """
    summary = report["summary"]
    lines = [
        "# ARTEX-Lite Assessment Report",
        "",
        f"Generated: {report['generated_at']}",
        "",
        "## Summary",
        "",
        f"- Assets: {summary['asset_count']}",
        f"- Asset relationships: {summary['asset_edge_count']}",
        f"- Actions: {summary['action_count']}",
        f"- Findings: {summary['finding_count']}",
        "",
        "## Assets",
        "",
        "| ID | Type | Value |",
        "| --- | --- | --- |",
    ]
    run = report.get("run")
    if run:
        run_lines = [
            "## Run metrics", "",
            f"- Run ID: `{_inline(run.get('run_id'))}`",
            f"- Status: `{_inline(run.get('status'))}`",
            f"- Duration: {run.get('duration_seconds', 0):.3f} seconds",
            f"- Input tokens: {run.get('input_tokens', 0)}",
            f"- Output tokens: {run.get('output_tokens', 0)}",
            f"- Total tokens: {run.get('total_tokens', 0)}",
            f"- LLM calls without complete usage: {run.get('incomplete_usage_calls', 0)}", "",
            "| Cycle | Seconds | Input | Output | Total | Incomplete calls |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for cycle in run.get("cycles", []):
            run_lines.append(f"| {cycle['cycle']} | {cycle['duration_seconds']:.3f} | {cycle['input_tokens']} | "
                             f"{cycle['output_tokens']} | {cycle['total_tokens']} | {cycle['incomplete_usage_calls']} |")
        lines[4:4] = [*run_lines, ""]
    for node in report["assets"]["nodes"]:
        lines.append("| {id} | {type} | {value} |".format(
            id=_cell(node.get("id")), type=_cell(node.get("node_type")), value=_cell(node.get("value"))))
    lines.extend(["", "## Exploration Actions", ""])
    if not report["exploration"]["actions"]:
        lines.append("No actions recorded.")
    for action in report["exploration"]["actions"]:
        lines.extend([
            f"### Action `{_inline(action.get('id'))}`",
            "",
            f"- Intent: `{_inline(action.get('intent_id'))}`",
            f"- Status: `{_inline(action.get('status'))}`",
            f"- Attempt: `{_inline(action.get('attempt_number'))}`",
            f"- Error signature: `{_inline(action.get('error_signature') or 'none')}`",
            "",
            "Stdout (truncated):",
            "",
            _code_fence(str(action.get("stdout_truncated") or "")),
            "",
            "Stderr (truncated):",
            "",
            _code_fence(str(action.get("stderr_truncated") or "")),
            "",
        ])
    lines.extend(["## Findings", ""])
    if not report["findings"]:
        lines.append("No findings recorded.")
    for finding in report["findings"]:
        lines.extend([
            f"### {_inline(finding.get('finding_type'))} — {_inline(finding.get('severity'))}",
            "",
            f"- Finding ID: `{_inline(finding.get('id'))}`",
            f"- Asset ID: `{_inline(finding.get('asset_id'))}`",
            f"- Confidence: `{_inline(finding.get('confidence'))}`",
            f"- Verification status: `{_inline(finding.get('verification_status'))}`",
            f"- Source ActionLog ID: `{_inline(finding.get('source_action_log_id') or 'none (scope seed)')}`",
            f"- Occurrences: `{finding.get('occurrence_count', 1)}`",
            f"- Source ActionLog IDs: `{_inline(', '.join(finding.get('source_action_log_ids', [])) or finding.get('source_action_log_id') or 'none')}`",
            f"- Source ActionLog valid: `{finding.get('source_action_log_valid')}`",
            "",
            "Evidence and finding data:",
            "",
            _code_fence(json.dumps(finding.get("data", {}), ensure_ascii=False, indent=2)),
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def export_report(asset_graph: AssetGraph, exploration_graph: ExplorationGraph,
                  storage: SQLiteStorage, destination: str | Path) -> tuple[Path, Path]:
    """Write Markdown and JSON reports using a shared base path.

    Args:
        asset_graph: Asset graph source.
        exploration_graph: Exploration history source.
        storage: SQLite store for finding and action evidence.
        destination: Output base path. A supplied ``.md`` or ``.json`` suffix
            is removed; both formats are written next to the resulting base.

    Returns:
        Tuple ``(markdown_path, json_path)`` for the generated files.

    Example:
        ``md_path, json_path = export_report(assets, history, store, "reports/run-1")``
    """
    base = Path(destination)
    if base.suffix.lower() in {".md", ".json"}:
        base = base.with_suffix("")
    base.parent.mkdir(parents=True, exist_ok=True)
    report = build_report(asset_graph, exploration_graph, storage)
    markdown_path, json_path = base.with_suffix(".md"), base.with_suffix(".json")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return markdown_path, json_path


def _cell(value: Any) -> str:
    """Escape untrusted text for a Markdown table cell."""
    return str(value if value is not None else "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _inline(value: Any) -> str:
    """Make a value safe to display inside a Markdown inline code span."""
    return str(value if value is not None else "").replace("`", "\\`").replace("\n", " ").replace("\r", " ")


def _code_fence(value: str) -> str:
    """Fence potentially adversarial content with a longer backtick run."""
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{value}\n{fence}"
