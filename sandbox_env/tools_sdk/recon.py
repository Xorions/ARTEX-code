"""Low-impact DNS and TCP connect reconnaissance tools."""

import socket
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from .utils import normalize_hostname, parse_ports

_DEFAULT_WEB_PORTS = "80,443,3000,5000,8000,8080,8443"
_MAX_SCAN_PORTS = 1024


def port_scan(host: str, ports: str = _DEFAULT_WEB_PORTS, timeout_seconds: int = 30) -> dict[str, Any]:
    """Run a bounded Nmap TCP connect scan and return parsed structured results.

    Uses Nmap ``-sT`` (a normal TCP connect scan), disables DNS resolution and
    host discovery, and does not run NSE scripts or exploit checks. Call only
    after confirming the host is in the active engagement scope. At most 1,024
    distinct ports may be requested in one call; split larger ranges into
    separate calls across multiple Intents so every call stays at or below the
    limit.

    Args:
        host: One DNS name or IP address. URL syntax, wildcard and whitespace
            are rejected; CIDR ranges are not accepted.
        ports: Comma-separated TCP ports/ranges, e.g. ``"22,80,443,8000-8002"``.
            Defaults to common web/lab ports
            ``"80,443,3000,5000,8000,8080,8443"`` so non-default HTTP ports
            such as 3000 are included during initial recon.
        timeout_seconds: Nmap host timeout from 1 through 120 seconds.

    Returns:
        Dict schema::

            {"host": str, "status": "ok" | "error" | "timeout",
             "ports": [{"port": int, "protocol": str, "state": str,
                        "service": str | None, "product": str | None,
                        "version": str | None}], "addresses": [str],
             "returncode": int | None, "error": str | None}

        Only ports reported by Nmap are included. Example:
        ``port_scan("192.0.2.10", ports="22,80,443")`` returns a dictionary
        whose ``ports`` field contains the XML-parsed port records.

    Raises:
        ValueError: If host, port expression, or timeout is invalid.

    Example:
        ``result = port_scan("192.0.2.10", ports="22,80,443")``
    """
    normalized_host = normalize_hostname(host)
    try:
        parsed_ports = parse_ports(ports, max_ports=_MAX_SCAN_PORTS)
    except ValueError as exc:
        if "exceeds max_ports" in str(exc):
            raise ValueError(
                f"{exc}; scan at most {_MAX_SCAN_PORTS} distinct ports per port_scan call. "
                "Split larger ranges into separate calls and include common web ports "
                f"{_DEFAULT_WEB_PORTS}"
            ) from exc
        raise
    if not 1 <= timeout_seconds <= 120:
        raise ValueError("timeout_seconds must be between 1 and 120")
    port_expression = ",".join(str(port) for port in parsed_ports)
    command = ["nmap", "-sT", "-Pn", "-n", "--reason", "--max-retries", "1",
               "--host-timeout", f"{timeout_seconds}s", "-p", port_expression, "-oX", "-", normalized_host]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=timeout_seconds + 5, check=False)
    except subprocess.TimeoutExpired:
        return {"host": normalized_host, "status": "timeout", "ports": [], "addresses": [],
                "returncode": None, "error": f"nmap exceeded {timeout_seconds + 5}s process timeout"}
    except OSError as exc:
        return {"host": normalized_host, "status": "error", "ports": [], "addresses": [],
                "returncode": None, "error": f"{type(exc).__name__}: {exc}"}
    try:
        root = ET.fromstring(completed.stdout)
    except ET.ParseError:
        return {"host": normalized_host, "status": "error", "ports": [], "addresses": [],
                "returncode": completed.returncode, "error": "nmap returned invalid XML"}
    addresses = [node.attrib["addr"] for node in root.findall(".//host/address") if "addr" in node.attrib]
    results = []
    for node in root.findall(".//host/ports/port"):
        service = node.find("service")
        state = node.find("state")
        results.append({
            "port": int(node.attrib["portid"]), "protocol": node.attrib["protocol"],
            "state": state.attrib.get("state", "unknown") if state is not None else "unknown",
            "service": service.attrib.get("name") if service is not None else None,
            "product": service.attrib.get("product") if service is not None else None,
            "version": service.attrib.get("version") if service is not None else None,
        })
    status = "ok" if completed.returncode == 0 else "error"
    return {"host": normalized_host, "status": status, "ports": results, "addresses": addresses,
            "returncode": completed.returncode,
            "error": None if status == "ok" else f"nmap exited with status {completed.returncode}"}


def dns_lookup(hostname: str) -> dict[str, Any]:
    """Resolve a single DNS name or IP to IPv4/IPv6 socket addresses.

    Uses the operating system resolver through ``socket.getaddrinfo``. It does
    not perform arbitrary record-type queries or contact a caller-selected
    resolver. Use only for names inside the authorized engagement.

    Args:
        hostname: One DNS name or IP literal. Schemes, paths, wildcards, and
            whitespace are rejected.

    Returns:
        Dict schema::

            {"hostname": str, "status": "ok" | "error",
             "records": [{"family": "IPv4" | "IPv6", "address": str}],
             "error": str | None}

        Records are deduplicated and sorted. Example:
        ``dns_lookup("example.test")`` may return IPv4 and IPv6 rows.

    Raises:
        ValueError: If hostname is not a single valid name or IP literal.

    Example:
        ``result = dns_lookup("192.0.2.10")``
    """
    normalized = normalize_hostname(hostname)
    try:
        answers = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        return {"hostname": normalized, "status": "error", "records": [],
                "error": f"{type(exc).__name__}: {exc}"}
    family_names = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}
    records = sorted({(family_names[family], sockaddr[0]) for family, _, _, _, sockaddr in answers
                      if family in family_names})
    return {"hostname": normalized, "status": "ok", "records": [
        {"family": family, "address": address} for family, address in records
    ], "error": None}
