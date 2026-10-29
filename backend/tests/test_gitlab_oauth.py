"""Access tokens expire after two hours; actions on a reviewer's behalf must
renew them instead of failing until the next login."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from app.core.gitlab_oauth import fresh_access_token
from app.models.user import User


def _user(db, expires_in_minutes):
    u = User(
        gitlab_user_id=7, username="r", gitlab_access_token="old-token",
        gitlab_refresh_token="refresh-1",
        gitlab_token_expires_at=datetime.now(timezone.utc) + timedelta(minutes=expires_in_minutes),
    )
    db.add(u)
    db.commit()
    return u


@patch("app.core.gitlab_oauth.httpx.post")
def test_valid_token_is_used_as_is(mock_post, db):
    u = _user(db, expires_in_minutes=30)
    assert fresh_access_token(db, u) == "old-token"
    mock_post.assert_not_called()


@patch("app.core.gitlab_oauth.httpx.post")
def test_expiring_token_is_renewed_and_stored(mock_post, db):
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: {"access_token": "new-token", "refresh_token": "refresh-2", "expires_in": 7200},
    )
    u = _user(db, expires_in_minutes=0)

    assert fresh_access_token(db, u) == "new-token"
    assert mock_post.call_args.kwargs["data"]["grant_type"] == "refresh_token"
    db.refresh(u)
    assert u.gitlab_refresh_token == "refresh-2"
    # SQLite (test DB) hands datetimes back without tzinfo.
    expires_at = u.gitlab_token_expires_at.replace(tzinfo=timezone.utc)
    assert expires_at > datetime.now(timezone.utc) + timedelta(minutes=100)


@patch("app.core.gitlab_oauth.httpx.post")
def test_rejected_renewal_falls_back_to_the_stored_token(mock_post, db):
    mock_post.return_value = MagicMock(status_code=400, json=lambda: {"error": "invalid_grant"})
    u = _user(db, expires_in_minutes=-5)
    assert fresh_access_token(db, u) == "old-token"
