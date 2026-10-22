"""Webhook preview endpoint — vulnerable to SSRF (CWE-918)."""

import urllib.request


def fetch_preview(url: str) -> bytes:
    """Fetch the given URL and return its body. Used to render link previews.

    VULNERABLE: `url` is passed straight to urllib without checking the host,
    so an attacker can target the cloud metadata endpoint (169.254.169.254)
    or internal services behind the firewall.
    """
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read()
