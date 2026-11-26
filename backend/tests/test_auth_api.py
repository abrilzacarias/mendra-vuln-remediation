"""RF-LOG-01 — verify data endpoints reject anonymous requests, and that the
OAuth redirect is well-formed."""

from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.database import get_db
from app.main import app


@pytest.fixture
def client(db):
    """TestClient that does NOT override current_user — so protected endpoints
    see unauthenticated requests."""
    def _override_get_db():
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


PROTECTED_ENDPOINTS = [
    "/api/v1/dashboard",
    "/api/v1/findings",
    "/api/v1/findings/sast-categories",
    "/api/v1/findings/some-finding-id",
    "/api/v1/patches/some-patch-id",
    "/api/v1/pull-requests",
    "/api/v1/pull-requests/1",
    "/api/v1/metrics",
    "/api/v1/auth/me",
]


@pytest.mark.parametrize("path", PROTECTED_ENDPOINTS)
def test_protected_endpoint_rejects_anonymous(client, path):
    r = client.get(path)
    assert r.status_code == 401, (
        f"{path} should require authentication, got {r.status_code}"
    )


def test_health_is_public(client):
    r = client.get("/health")
    assert r.status_code == 200


def test_login_redirects_to_gitlab(client, monkeypatch):
    monkeypatch.setattr(settings, "gitlab_oauth_client_id", "test-client-id")
    # Pin the browser-facing URL: the machine's .env must not decide the outcome.
    monkeypatch.setattr(settings, "gitlab_public_url", "http://localhost:8929")
    r = client.get("/api/v1/auth/gitlab/login", follow_redirects=False)
    assert r.status_code in (302, 307)
    location = r.headers["location"]
    parsed = urlparse(location)
    assert parsed.netloc.startswith("localhost:8929"), f"unexpected redirect: {location}"
    qs = parse_qs(parsed.query)
    assert qs["client_id"] == ["test-client-id"]
    assert qs["response_type"] == ["code"]
    assert "state" in qs


def test_login_fails_without_client_id(client, monkeypatch):
    monkeypatch.setattr(settings, "gitlab_oauth_client_id", "")
    r = client.get("/api/v1/auth/gitlab/login")
    assert r.status_code == 500


def test_callback_rejects_bad_state(client):
    r = client.get("/api/v1/auth/gitlab/callback?code=xyz&state=wrong-state")
    assert r.status_code == 400


def test_callback_rejects_missing_code(client):
    r = client.get("/api/v1/auth/gitlab/callback?state=anything")
    assert r.status_code == 400


# ── email / password accounts ────────────────────────────────────────────────


def test_register_creates_account_and_session(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "Alice@Example.com", "password": "hunter2hunter", "name": "Alice"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["email"] == "Alice@Example.com"
    assert body["name"] == "Alice"
    # A fresh email account has no GitLab identity yet — this drives onboarding.
    assert body["has_gitlab"] is False
    # The register call established a session, so /me now resolves on the same client.
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["id"] == body["id"]


def test_register_rejects_duplicate_email(client):
    payload = {"email": "dup@example.com", "password": "longenough1"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 200
    # Case-insensitive: the normalized email collides.
    second = client.post(
        "/api/v1/auth/register",
        json={"email": "DUP@example.com", "password": "longenough1"},
    )
    assert second.status_code == 409


def test_register_rejects_short_password(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "shorty@example.com", "password": "short"},
    )
    assert r.status_code == 422


def test_register_rejects_invalid_email(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "longenough1"},
    )
    assert r.status_code == 422


def test_login_succeeds_after_register(client):
    client.post(
        "/api/v1/auth/register",
        json={"email": "bob@example.com", "password": "correcthorse"},
    )
    client.post("/api/v1/auth/logout")
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "correcthorse"},
    )
    assert r.status_code == 200
    assert r.json()["email"] == "bob@example.com"


def test_login_rejects_wrong_password(client):
    client.post(
        "/api/v1/auth/register",
        json={"email": "carol@example.com", "password": "correcthorse"},
    )
    client.post("/api/v1/auth/logout")
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "carol@example.com", "password": "wrongpassword"},
    )
    assert r.status_code == 401
