"""Input parsing and normalization helpers for the local tools SDK."""

import ipaddress
from urllib.parse import urlsplit, urlunsplit


def parse_ports(ports: str, max_ports: int = 1024) -> list[int]:
    """Parse comma-separated TCP port numbers and inclusive ranges.

    Args:
        ports: Expression such as ``"80,443,8000-8002"``. Empty items, zero,
            and ports above 65535 are rejected.
        max_ports: Maximum distinct ports accepted; defaults to 1024 to bound
            work per scan.

    Returns:
        A sorted list of unique integers; the example expression returns
        ``[80, 443, 8000, 8001, 8002]``.

    Raises:
        ValueError: For malformed input, invalid ports, or too many ports.

    Example:
        ``parse_ports("80, 443,8000-8001")`` returns ``[80, 443, 8000, 8001]``.
    """
    if not isinstance(ports, str) or not ports.strip() or max_ports < 1:
        raise ValueError("ports must be non-empty and max_ports must be positive")
    found: set[int] = set()
    for item in ports.split(","):
        token = item.strip()
        parts = token.split("-")
        if not token or len(parts) not in (1, 2) or any(not part.isdecimal() for part in parts):
            raise ValueError(f"invalid port expression: {token}")
        start, end = int(parts[0]), int(parts[-1])
        if start < 1 or end > 65535 or start > end:
            raise ValueError(f"port range out of bounds: {token}")
        found.update(range(start, end + 1))
        if len(found) > max_ports:
            raise ValueError(f"port expression exceeds max_ports={max_ports}")
    return sorted(found)


def normalize_hostname(hostname: str) -> str:
    """Normalize one DNS name or IP literal to lowercase ASCII form.

    Args:
        hostname: A single hostname or IP address; URL components, whitespace,
            wildcards, and empty values are rejected.

    Returns:
        A lowercase IDNA DNS name without a final dot, or canonical IP string.
        Example: ``"Exämple.org."`` becomes ``"xn--exmple-cua.org"``.

    Raises:
        ValueError: If input is not one valid hostname or IP address.

    Example:
        ``normalize_hostname("Example.COM.")`` returns ``"example.com"``.
    """
    if not hostname or hostname != hostname.strip() or any(char in hostname for char in "/@?#*"):
        raise ValueError("hostname must be a single host without URL components")
    value = hostname.rstrip(".")
    if not value:
        raise ValueError("hostname must not be empty")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if ":" in value:
            raise ValueError("invalid IP address")
        try:
            ascii_name = value.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("invalid hostname") from exc
        if len(ascii_name) > 253 or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            or not all(char.isalnum() or char == "-" for char in label)
            for label in ascii_name.split(".")
        ):
            raise ValueError("invalid hostname")
        return ascii_name


def normalize_http_url(url: str) -> str:
    """Validate and canonicalize an absolute HTTP(S) URL.

    Args:
        url: Absolute HTTP or HTTPS URL. Embedded username/password values are
            rejected; URL fragments are removed.

    Returns:
        Normalized URL with lowercase scheme/host, default port removed, path
        and query preserved. Example: ``"HTTPS://Example.com:443/a#x"`` becomes
        ``"https://example.com/a"``.

    Raises:
        ValueError: If scheme, hostname, credentials, or port is invalid.

    Example:
        ``normalize_http_url("http://Example.test:80/status")`` returns
        ``"http://example.test/status"``.
    """
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError("url must be a non-empty absolute URL")
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("only absolute HTTP(S) URLs are supported")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL credentials are not allowed")
        host = normalize_hostname(parsed.hostname)
        port = parsed.port
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"invalid HTTP(S) URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
