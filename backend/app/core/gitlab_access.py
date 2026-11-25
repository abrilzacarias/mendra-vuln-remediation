from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.telemetry import log_event
from app.models.repository import Repository
from app.models.user import User


def assert_repo_access(db: Session, repo: Repository, user: User) -> None:
    """RF-AUT-01: raise 403 and record access_denied if the user is not linked to the repo."""
    if user not in repo.users:
        log_event(db, "repository", repo.id, "access_denied", {
            "actor_user_id": user.id,
            "actor_username": user.username,
        })
        db.commit()
        raise HTTPException(status_code=403, detail="Access denied")
