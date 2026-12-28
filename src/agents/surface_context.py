"""Compact, typed summaries of previously confirmed target surface data."""

import ast
import ipaddress
import json
import re
from urllib.parse import urlsplit
from typing import Any

from src.harness.guardrails import _target_matches
from src.memory.asset_graph import AssetGraph
from src.memory.storage import SQLiteStorage


def build_known_surface_context(storage: SQLiteStorage, asset_graph: AssetGraph,
                                scope: dict[str, Any], *, max_hosts: int = 8,
                                max_ports_per_state: int = 12, max_endpoints: int = 8) -> str:
    """Summarize known hosts, DNS addresses, HTTP endpoints, and TCP states.

    Only structured output from successful ActionLogs is considered. Values are
    normalized and bounded before insertion into model context. The summary is
    informational and never changes targets.allowed.

    Args:
        storage: SQLite storage containing prior ActionLogs and Intents.
        asset_graph: Graph used to resolve each Intent target asset to its host.
        scope: Current validated scope mapping.
        max_hosts: Maximum number of host rows to include.
        max_ports_per_state: Maximum open or closed ports per host.
        max_endpoints: Maximum confirmed HTTP base URLs to include.

    Returns:
        A compact Markdown section suitable for Planner and Worker prompts.

    Example:
        ``context = build_known_surface_context(storage, assets, scope)``
    """
    if min(max_hosts, max_ports_per_state, max_endpoints) < 1:
        raise ValueError("Known-surface output limits must be positive")
    allowed = scope.get("targets", {}).get("allowed", [])
    denied = scope.get("targets", {}).get("denied", [])
    hosts: dict[str, dict[str, Any]] = {}

    for action in storage.list_action_logs():
        if action.get("status") != "success":
            continue
        source_intent = storage.get_intent(str(action.get("intent_id", "")))
        if not source_intent:
            continue
        node = asset_graph.get_node(str(source_intent.get("target_asset_id", ""))) or {}
        host = _safe_host(node.get("value"))
        if not host or any(_target_matches(host, rule) for rule in denied):
            continue
        if not any(_target_matches(host, rule) for rule in allowed):
            continue
        tools = set(action.get("tools_used", []))
        if not tools.intersection({"recon.dns_lookup", "recon.port_scan", "web.http_probe",
                                   "web.fetch_headers", "web.http_request"}):
            continue
        payload = _structured_output(action.get("stdout_truncated", ""))
        if not payload:
            continue
        entry = hosts.setdefault(host, {"ips": set(), "open": set(), "closed": set(), "endpoints": set()})

        if tools.intersection({"recon.dns_lookup", "recon.port_scan"}):
            if payload.get("status") != "ok":
                continue
            observed_host = payload.get("hostname", payload.get("host"))
            if not isinstance(observed_host, str) or observed_host.strip().rstrip(".").casefold() != host.casefold():
                continue
            addresses = _recon_addresses(payload)
            for address in addresses:
                entry["ips"].add(address)
            for port_row in payload.get("ports", []) if isinstance(payload.get("ports"), list) else []:
                if not isinstance(port_row, dict):
                    continue
                port = port_row.get("port")
                protocol = port_row.get("protocol")
                state = str(port_row.get("state", "")).casefold()
                if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                    continue
                if not isinstance(protocol, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,8}", protocol):
                    continue
                service = port_row.get("service")
                service_text = (f" ({service})" if isinstance(service, str)
                                and re.fullmatch(r"[a-zA-Z0-9._+-]{1,32}", service) else "")
                rendered = f"{port}/{protocol.casefold()}{service_text}"
                if state == "open":
                    entry["open"].add(rendered)
                elif state == "closed":
                    entry["closed"].add(rendered)

        if tools.intersection({"web.http_probe", "web.fetch_headers", "web.http_request"}):
            status = payload.get("status")
            if (not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599
                    or payload.get("error")):
                continue
            url = _confirmed_base_url(payload.get("url"), host, entry["ips"], allowed, denied)
            if url:
                entry["endpoints"].add(url)

    lines = [
        "Known Surface / Active Endpoints (confirmed observations; scope remains authoritative):",
        "Prefer confirmed endpoints. Do not repeat probes to confirmed-closed ports unless the current objective explicitly requests it.",
        "Resolved IPs are context only; use an IP only when runtime lab alias validation explicitly permits it.",
    ]
    for host in sorted(hosts)[:max_hosts]:
        data = hosts[host]
        parts = [f"- {host}"]
        ips = sorted(data["ips"])
        if ips:
            parts.append(f"resolved: {', '.join(ips[:4])}")
        endpoints = sorted(data["endpoints"])
        if endpoints:
            parts.append(f"HTTP confirmed: {', '.join(endpoints[:max_endpoints])}")
        lines.append("; ".join(parts))
        opened = sorted(data["open"])
        closed = sorted(data["closed"])
        if opened:
            lines.append(f"  TCP open: {', '.join(opened[:max_ports_per_state])}")
        if closed:
            lines.append(f"  TCP closed: {', '.join(closed[:max_ports_per_state])}")
    if not hosts:
        lines.append("- No confirmed surface data yet.")
    return "\n".join(lines)


def extract_confirmed_http_endpoints(context: str, *, maximum: int = 8) -> list[str]:
    """Extract bounded origin URLs from the generated known-surface section.

    Args:
        context: Output from ``build_known_surface_context``.
        maximum: Maximum number of endpoints to return.

    Returns:
        Deduplicated origin URLs in the context's stable order.

    Example:
        ``extract_confirmed_http_endpoints(context)`` returns
        ``["http://juice-shop:3000"]`` when that endpoint was confirmed.
    """
    if maximum < 1:
        raise ValueError("maximum must be positive")
    endpoints: list[str] = []
    for match in re.findall(r"https?://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?", context):
        if match not in endpoints:
            endpoints.append(match)
        if len(endpoints) >= maximum:
            break
    return endpoints


def extract_known_open_ports(context: str, *, host: str | None = None,
                             maximum: int = 12) -> list[int]:
    """Extract bounded open TCP ports from the generated known-surface section.

    Args:
        context: Output from ``build_known_surface_context``.
        host: Optional hostname/IP to restrict extraction to one host section.
            When omitted, open TCP ports from all listed hosts are merged.
        maximum: Maximum number of ports to return.

    Returns:
        Valid deduplicated open TCP ports in stable discovery order.

    Example:
        ``extract_known_open_ports(context, host="juice-shop")`` returns
        ``[3000]`` when that port was confirmed open by ``recon.port_scan``.
    """
    if maximum < 1:
        raise ValueError("maximum must be positive")
    wanted = host.strip().rstrip(".").casefold() if isinstance(host, str) and host.strip() else None
    ports: list[int] = []
    current_host: str | None = None
    for line in (context or "").splitlines():
        if line.startswith("- "):
            current_host = line[2:].split(";", 1)[0].strip().rstrip(".").casefold()
            continue
        match = re.match(r"^\s+TCP open:\s*(.+)$", line)
        if not match:
            continue
        if wanted is not None and current_host != wanted:
            continue
        for item in match.group(1).split(","):
            port_match = re.match(r"\s*(\d{1,5})/([A-Za-z0-9_-]+)", item)
            if not port_match or port_match.group(2).casefold() != "tcp":
                continue
            port = int(port_match.group(1))
            if not 1 <= port <= 65535 or port in ports:
                continue
            ports.append(port)
            if len(ports) >= maximum:
                return ports
    return ports


def _structured_output(output: Any) -> dict[str, Any] | None:
    if not isinstance(output, str) or not output.strip():
        return None
    try:
        result = json.loads(output)
    except json.JSONDecodeError:
        try:
            result = ast.literal_eval(output)
        except (SyntaxError, ValueError):
            return None
    return result if isinstance(result, dict) else None


def _safe_host(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    host = value.strip().rstrip(".")
    if not host or len(host) > 253 or any(char.isspace() for char in host):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if any(not re.fullmatch(r"[A-Za-z0-9*_.-]{1,63}", label) for label in host.split(".")):
            return None
    return host


def _recon_addresses(payload: dict[str, Any]) -> set[str]:
    addresses: set[str] = set()
    records = payload.get("records", [])
    if isinstance(records, list):
        values = [item.get("address") for item in records if isinstance(item, dict)]
    else:
        values = []
    raw_addresses = payload.get("addresses", [])
    if isinstance(raw_addresses, list):
        values.extend(raw_addresses)
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            addresses.add(str(ipaddress.ip_address(value.strip())))
        except ValueError:
            continue
    return addresses


def _confirmed_base_url(url: Any, host: str, known_ips: set[str],
                        allowed: list[dict[str, Any]], denied: list[dict[str, Any]]) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        parsed = urlsplit(url)
        target_host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not target_host or parsed.username or parsed.password:
        return None
    is_allowed_hostname = target_host.casefold().rstrip(".") == host.casefold().rstrip(".")
    try:
        is_known_ip = str(ipaddress.ip_address(target_host)) in known_ips
    except ValueError:
        is_known_ip = False
    if any(_target_matches(target_host, rule) for rule in denied):
        return None
    if not is_allowed_hostname and not is_known_ip:
        return None
    default_port = 80 if parsed.scheme == "http" else 443
    authority = target_host if port in (None, default_port) else f"{target_host}:{port}"
    return f"{parsed.scheme.lower()}://{authority}"
