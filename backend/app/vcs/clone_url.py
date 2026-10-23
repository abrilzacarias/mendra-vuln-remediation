"""Credential injection for `git clone` of private GitLab repos.

GitLab accepts OAuth tokens via the `oauth2:<token>@host` form in the clone
URL. This module keeps that formatting (and the inverse: stripping the token
back out for safe logging) in one place so no caller accidentally logs an
URL with the token embedded.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit


# Match `scheme://user:token@host...` and capture the host part so we can
# produce a token-free representation for logs.
_AUTH_IN_URL_RE = re.compile(r"^(?P<scheme>https?://)(?P<auth>[^/@]+@)(?P<rest>.+)$")


def with_oauth_token(repo_url: str, access_token: str) -> str:
    """Return `repo_url` with the token injected as GitLab's `oauth2:<token>@host` form.

    If the URL already carries credentials, they are overwritten. If the
    scheme is not HTTP/HTTPS (e.g. SSH `git@gitlab:...`) the URL is returned
    unchanged — SSH relies on key material, not tokens.
    """
    if not access_token:
        return repo_url
    split = urlsplit(repo_url)
    if split.scheme not in ("http", "https"):
        return repo_url
    # Strip any existing userinfo on the netloc, then re-insert `oauth2:TOKEN@`.
    host_and_port = split.netloc.rsplit("@", 1)[-1]
    netloc = f"oauth2:{access_token}@{host_and_port}"
    return urlunsplit((split.scheme, netloc, split.path, split.query, split.fragment))


def strip_credentials(repo_url: str) -> str:
    """Return `repo_url` with any `user:pass@` userinfo removed — safe to log."""
    m = _AUTH_IN_URL_RE.match(repo_url)
    if not m:
        return repo_url
    return f"{m.group('scheme')}{m.group('rest')}"
