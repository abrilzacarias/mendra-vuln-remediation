"""Per-repository access control derived from the user's GitLab role.

Mendra does not define its own roles (see docs/access-control.md). Each user's
authority on a repository is their GitLab project access level, fetched with the
user's own OAuth token — GitLab stays the single source of truth.

Actions that are GitLab operations (merging an MR) are already enforced by
GitLab when Mendra acts with the reviewer's token. These helpers guard the
Mendra-only mutations GitLab cannot see: false-positive verdicts, patch
discard / override-publish, and per-repo configuration.
"""

from __future__ import annotations

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.gitlab_oauth import fresh_access_token
from app.core.telemetry import log_event
from app.models.repository import Repository
from app.models.user import User

# GitLab access levels — https://docs.gitlab.com/ee/api/access_requests.html
GUEST = 10
REPORTER = 20
DEVELOPER = 30
MAINTAINER = 40
OWNER = 50

# Mendra thresholds (policy, see docs/access-control.md):
#   REVIEW    — mutate Mendra-only state and trigger merge/ready
#   CONFIGURE — change what gets scanned and patched for everyone on the repo
REVIEW_LEVEL = DEVELOPER
CONFIGURE_LEVEL = OWNER


def gitlab_access_level(user: User, project_id: int, db: Session) -> int:
    """Return `user`'s effective access level on the GitLab project, or 0.

    Queried with the user's own OAuth token so the answer is exactly what
    GitLab would enforce. 404 means the user cannot see the project → level 0.
    """
    try:
        resp = httpx.get(
            f"{settings.gitlab_url}/api/v4/projects/{project_id}",
            headers={"Authorization": f"Bearer {fresh_access_token(db, user)}"},
            timeout=15,
        )
    except httpx.RequestError as exc:
        raise HTTPException(502, f"Could not reach GitLab: {exc}") from exc
    if resp.status_code == 401:
        raise HTTPException(401, "GitLab rejected your token. Please sign in again.")
    if resp.status_code == 404:
        return 0
    if resp.status_code != 200:
        raise HTTPException(502, f"GitLab returned {resp.status_code}")

    perms = resp.json().get("permissions") or {}
    project = (perms.get("project_access") or {}).get("access_level") or 0
    group = (perms.get("group_access") or {}).get("access_level") or 0
    return max(project, group)


def assert_repo_access(user: User, repo: Repository, db: Session, min_level: int) -> int:
    """Raise 403 unless `user` holds at least `min_level` on `repo`. Returns the
    resolved level so callers can reuse it.

    RF-AUT-01: denied access is recorded in the event log before raising.
    A repo with no GitLab project link was created out-of-band and carries no
    inherited authority to check, so we do not block — GitLab is not in the loop.

    RF-MCP-01: MCP service users bypass GitLab token calls and are granted
    OWNER level implicitly — the MCP token already authenticates the operator.
    """
    if getattr(user, "is_mcp_service", False):
        return OWNER
    if repo.gitlab_project_id is None:
        return OWNER
    level = gitlab_access_level(user, repo.gitlab_project_id, db)
    if level < min_level:
        log_event(db, "repository", repo.id, "access_denied", {
            "actor_user_id": user.id,
            "actor_username": user.username,
            "gitlab_level": level,
            "required_level": min_level,
        })
        db.commit()
        raise HTTPException(403, "Insufficient GitLab access for this action")
    return level
