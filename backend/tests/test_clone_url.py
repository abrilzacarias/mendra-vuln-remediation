"""Tests for item 15 — OAuth token injection in clone URLs."""

from app.vcs.clone_url import strip_credentials, with_oauth_token


def test_injects_oauth2_prefix_into_https_url():
    url = "https://gitlab.example.com/org/repo.git"
    out = with_oauth_token(url, "glpat-abc123")
    assert out == "https://oauth2:glpat-abc123@gitlab.example.com/org/repo.git"


def test_http_also_supported():
    """Self-hosted dev GitLab commonly runs over HTTP during tests."""
    url = "http://localhost:8929/root/demo.git"
    out = with_oauth_token(url, "t")
    assert out == "http://oauth2:t@localhost:8929/root/demo.git"


def test_ssh_url_is_passed_through_unchanged():
    """SSH URLs rely on key material, not tokens — don't rewrite them."""
    url = "git@gitlab.example.com:org/repo.git"
    assert with_oauth_token(url, "glpat-abc123") == url


def test_empty_token_returns_original_url():
    url = "https://gitlab.example.com/org/repo.git"
    assert with_oauth_token(url, "") == url
    assert with_oauth_token(url, None) == url  # type: ignore[arg-type]


def test_existing_credentials_are_replaced():
    """If the URL already carries auth (shouldn't but defensive), overwrite it."""
    url = "https://old:creds@gitlab.example.com/org/repo.git"
    out = with_oauth_token(url, "new-token")
    assert out == "https://oauth2:new-token@gitlab.example.com/org/repo.git"


def test_url_with_port_preserved():
    url = "https://gitlab.example.com:8443/org/repo.git"
    out = with_oauth_token(url, "t")
    assert "gitlab.example.com:8443" in out
    assert out.startswith("https://oauth2:t@")


# ── strip_credentials: safe for logging ─────────────────────────────────────


def test_strip_credentials_removes_userinfo():
    url = "https://oauth2:glpat-abc123@gitlab.example.com/org/repo.git"
    assert strip_credentials(url) == "https://gitlab.example.com/org/repo.git"


def test_strip_credentials_leaves_plain_url_alone():
    url = "https://gitlab.example.com/org/repo.git"
    assert strip_credentials(url) == url


def test_strip_credentials_handles_token_with_special_chars():
    url = "https://oauth2:token-with-dashes_123@gitlab.example.com/org/repo.git"
    out = strip_credentials(url)
    assert "token-with-dashes_123" not in out
    assert out == "https://gitlab.example.com/org/repo.git"
