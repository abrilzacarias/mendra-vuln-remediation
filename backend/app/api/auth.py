"""RF-LOG-01 — OAuth 2.0 Authorization Code Flow against the self-hosted GitLab.

Flow:
  1. User hits GET /auth/gitlab/login → we redirect to GitLab's authorize URL
     with a random `state` parameter (CSRF guard) stashed in the session.
  2. GitLab bounces back to GET /auth/gitlab/callback?code=…&state=… .
  3. We verify the state, exchange `code` for an access_token, call
     GitLab's /user to identify the person, upsert a User row with the token,
     and finally bounce the browser back to the dashboard with a signed
     session cookie carrying `user_id`.

Session storage: Starlette's SessionMiddleware (signed cookies). Fine for a
self-hosted dev tool; swap to Redis-backed sessions for prod if needed.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.gitlab_oauth import store_tokens
from app.core.database import get_db
from app.core.passwords import hash_password, verify_password
from app.models.user import User

log = structlog.get_logger()

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Deliberately loose: a syntactic sanity check, not RFC 5322. The real proof an
# address exists is delivery, which a self-hosted dev tool does not attempt.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MIN_PASSWORD_LEN = 8


class RegisterRequest(BaseModel):
    email: str
    password: str
    name: str | None = None


class LoginRequest(BaseModel):
    email: str
    password: str


def _user_payload(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "name": user.name,
        "avatar_url": user.avatar_url,
        # Drives the onboarding flow: a freshly registered email account has no
        # GitLab token yet, so the UI shows a "Connect GitLab" step first.
        "has_gitlab": user.gitlab_user_id is not None,
    }


def _safe_next(raw: str) -> str:
    """Whitelist a post-login redirect to a relative in-app path. Rejects
    absolute/protocol-relative URLs so the OAuth round-trip can't be turned
    into an open redirect."""
    if raw.startswith("/") and not raw.startswith("//"):
        return raw
    return ""


# ── endpoints ──────────────────────────────────────────────────────────────


@router.get("/gitlab/login")
def gitlab_login(request: Request, next: str = ""):
    if not settings.gitlab_oauth_client_id:
        raise HTTPException(500, "GitLab OAuth not configured (set GITLAB_OAUTH_CLIENT_ID)")
    state = secrets.token_urlsafe(32)
    request.session["oauth_state"] = state
    # `next` lets the onboarding "Connect GitLab" button return the user to
    # /onboarding after linking instead of the default post-login landing.
    request.session["post_login_redirect"] = _safe_next(next)
    params = {
        "client_id": settings.gitlab_oauth_client_id,
        "redirect_uri": settings.oauth_redirect_uri,
        "response_type": "code",
        "state": state,
        "scope": "read_user read_api read_repository api",
    }
    return RedirectResponse(f"{settings.gitlab_public_url}/oauth/authorize?{urlencode(params)}")


@router.get("/gitlab/callback")
def gitlab_callback(request: Request, code: str = "", state: str = "", db: Session = Depends(get_db)):
    expected = request.session.pop("oauth_state", None)
    if not state or state != expected:
        raise HTTPException(400, "Invalid OAuth state (possible CSRF)")
    if not code:
        raise HTTPException(400, "Missing authorization code")

    # The backend reaches GitLab over the docker network at http://gitlab,
    # not the browser-facing http://localhost:8929. Use `gitlab_url` for this.
    token_url = f"{settings.gitlab_url}/oauth/token"
    try:
        resp = httpx.post(
            token_url,
            data={
                "client_id": settings.gitlab_oauth_client_id,
                "client_secret": settings.gitlab_oauth_client_secret,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": settings.oauth_redirect_uri,
            },
            timeout=15,
        )
    except httpx.RequestError as exc:
        log.error("oauth.token_exchange_failed", error=str(exc))
        raise HTTPException(502, f"Could not reach GitLab token endpoint: {exc}") from exc

    if resp.status_code != 200:
        log.error("oauth.token_exchange_rejected", status=resp.status_code, body=resp.text[:300])
        raise HTTPException(502, f"GitLab rejected the token exchange: {resp.text[:200]}")

    token_response = resp.json()
    access_token = token_response.get("access_token")
    if not access_token:
        raise HTTPException(502, "GitLab response missing access_token")

    # Identify the user
    me = httpx.get(
        f"{settings.gitlab_url}/api/v4/user",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15,
    )
    if me.status_code != 200:
        raise HTTPException(502, f"GitLab /user call failed: {me.status_code}")
    profile = me.json()

    now = datetime.now(timezone.utc)
    existing = db.query(User).filter_by(gitlab_user_id=profile["id"]).first()
    session_user_id = request.session.get("user_id")
    current = db.get(User, session_user_id) if session_user_id else None
    post_login = request.session.pop("post_login_redirect", "") or ""

    if current is not None and current.gitlab_user_id is None:
        # Linking GitLab to an already-logged-in email/password account.
        if existing is not None and existing.id != current.id:
            # This GitLab identity is already attached to a different account;
            # refuse to silently merge the two and bounce back with an error.
            # The email session (current.id) is untouched, so the user stays
            # logged in and can retry with a different GitLab account.
            return RedirectResponse(
                f"{settings.dashboard_url}/onboarding?gitlab_error=already_linked"
            )
        user = current
        user.gitlab_user_id = profile["id"]
        user.username = user.username or profile.get("username", "")
        user.email = user.email or profile.get("email")
        user.name = user.name or profile.get("name")
        user.avatar_url = profile.get("avatar_url")
        store_tokens(user, token_response)
        user.last_login_at = now
    elif existing is not None:
        user = existing
        user.username = profile.get("username", user.username)
        user.email = profile.get("email")
        user.name = profile.get("name")
        user.avatar_url = profile.get("avatar_url")
        store_tokens(user, token_response)
        user.last_login_at = now
    else:
        user = User(
            gitlab_user_id=profile["id"],
            username=profile.get("username", ""),
            email=profile.get("email"),
            name=profile.get("name"),
            avatar_url=profile.get("avatar_url"),
            gitlab_access_token=access_token,
            last_login_at=now,
        )
        store_tokens(user, token_response)
        db.add(user)
    db.commit()
    db.refresh(user)

    request.session["user_id"] = user.id
    log.info("oauth.login_ok", user_id=user.id, username=user.username)
    return RedirectResponse(f"{settings.dashboard_url}{post_login or '/dashboard'}")


@router.post("/register")
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    email_norm = body.email.strip().lower()
    if not _EMAIL_RE.match(email_norm):
        raise HTTPException(422, "Enter a valid email address")
    if len(body.password) < _MIN_PASSWORD_LEN:
        raise HTTPException(422, f"Password must be at least {_MIN_PASSWORD_LEN} characters")
    if db.query(User).filter_by(email_normalized=email_norm).first():
        raise HTTPException(409, "An account with this email already exists")

    name = (body.name or "").strip() or None
    user = User(
        username=email_norm.split("@")[0][:100],
        email=body.email.strip(),
        email_normalized=email_norm,
        password_hash=hash_password(body.password),
        name=name,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    request.session["user_id"] = user.id
    log.info("auth.register_ok", user_id=user.id)
    return _user_payload(user)


@router.post("/login")
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email_norm = body.email.strip().lower()
    user = db.query(User).filter_by(email_normalized=email_norm).first()
    # Same error whether the account is missing or the password is wrong, so the
    # endpoint does not reveal which emails are registered.
    if not user or not user.password_hash or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    request.session["user_id"] = user.id
    log.info("auth.login_ok", user_id=user.id)
    return _user_payload(user)


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return {"status": "ok"}


# ── dependency ─────────────────────────────────────────────────────────────


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Dependency that returns the authenticated user, 401 if no session.

    Also accepts an X-MCP-Token header for the MCP server integration. When
    the token matches settings.mcp_api_token the first registered user is
    returned as the service identity with full access (is_mcp_service=True).
    """
    mcp_token = request.headers.get("X-MCP-Token", "")
    if mcp_token and settings.mcp_api_token and mcp_token == settings.mcp_api_token:
        user = db.query(User).first()
        if user is None:
            raise HTTPException(503, "No users registered; complete onboarding before using the MCP")
        # RF-MCP-01: service flag lets assert_repo_access skip GitLab token calls.
        user.is_mcp_service = True  # type: ignore[attr-defined]
        return user

    user_id = request.session.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user = db.get(User, user_id)
    if not user:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session user no longer exists")
    return user


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    """Non-raising variant for endpoints that work for both anon and logged-in users."""
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return db.get(User, user_id)


# /me needs to be defined AFTER current_user is in scope (FastAPI resolves the
# dependency at import time via introspection).
@router.get("/me")
def me(user: User = Depends(current_user)):
    return _user_payload(user)
