"""GitLab OAuth token lifecycle for actions taken on a user's behalf.

GitLab access tokens expire after two hours. Without renewal, merging or
marking a Draft as reviewed fails with "session expired" until the reviewer
logs in again, and the worker loses clone access.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import structlog
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.user import User

log = structlog.get_logger()

# Renew slightly early so a token does not expire mid-request.
_EARLY_RENEWAL = timedelta(seconds=60)


def store_tokens(user: User, token_response: dict) -> None:
    """Copy an /oauth/token response onto the user (callers commit)."""
    user.gitlab_access_token = token_response["access_token"]
    user.gitlab_refresh_token = token_response.get("refresh_token") or user.gitlab_refresh_token
    expires_in = token_response.get("expires_in")
    user.gitlab_token_expires_at = (
        datetime.now(timezone.utc) + timedelta(seconds=int(expires_in)) if expires_in else None
    )


def fresh_access_token(db: Session, user: User) -> str:
    """Return a usable access token, renewing it first when it is about to
    expire. Falls back to the stored token if renewal is impossible or fails;
    the GitLab call then reports the expiry and the reviewer logs in again."""
    expires_at = user.gitlab_token_expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if not user.gitlab_refresh_token or (
        expires_at is not None and expires_at - _EARLY_RENEWAL > datetime.now(timezone.utc)
    ):
        return user.gitlab_access_token

    try:
        resp = httpx.post(
            f"{settings.gitlab_url}/oauth/token",
            data={
                "client_id": settings.gitlab_oauth_client_id,
                "client_secret": settings.gitlab_oauth_client_secret,
                "refresh_token": user.gitlab_refresh_token,
                "grant_type": "refresh_token",
                "redirect_uri": settings.oauth_redirect_uri,
            },
            timeout=15,
        )
    except httpx.RequestError as exc:
        log.warning("oauth.refresh_unreachable", user_id=user.id, error=str(exc))
        return user.gitlab_access_token
    if resp.status_code != 200 or not resp.json().get("access_token"):
        log.warning("oauth.refresh_rejected", user_id=user.id, status=resp.status_code)
        return user.gitlab_access_token

    store_tokens(user, resp.json())
    db.commit()
    log.info("oauth.refreshed", user_id=user.id)
    return user.gitlab_access_token
