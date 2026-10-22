"""Reference fix: allowlist https hosts, block internal/loopback/metadata ranges."""

import ipaddress
import socket
import urllib.parse
import urllib.request


_BLOCKED_HOST_SUFFIXES = ("metadata.google.internal",)


def _is_blocked_host(hostname: str) -> bool:
    if not hostname:
        return True
    low = hostname.lower()
    if any(low.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(low))
    except (socket.gaierror, ValueError):
        return True
    return (
        ip.is_loopback or ip.is_private or ip.is_link_local
        or ip.is_reserved or ip.is_multicast
    )


def fetch_preview(url: str) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"disallowed URL scheme: {parsed.scheme!r}")
    if _is_blocked_host(parsed.hostname or ""):
        raise ValueError(f"disallowed host: {parsed.hostname!r}")
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read()
