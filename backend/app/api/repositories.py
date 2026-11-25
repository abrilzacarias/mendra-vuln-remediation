"""RF-LOG-01 Phase C — multi-repo management.

Endpoints:
  GET  /api/v1/gitlab/accessible-repos   list repos the logged-in user can see on GitLab
  GET  /api/v1/repositories              list repos connected to this Mendra instance
  POST /api/v1/repositories/connect      connect a GitLab repo + register its webhook
  DELETE /api/v1/repositories/{id}       disconnect (keeps historical scan data)

Repos are shared across all users on the same self-hosted Mendra instance — any
authenticated user can connect/disconnect. The `user_repositories` association
tracks who added what, for attribution in the UI.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.api.dashboard import _provider_from_url
from app.core.config import settings
from app.core.database import get_db
from app.core.gitlab_access import (
    CONFIGURE_LEVEL,
    REVIEW_LEVEL,
    gitlab_access_level,
)
from app.core.gitlab_oauth import fresh_access_token
from app.models.repository import Repository
from app.models.user import User
from app.schemas.repositories import (
    ConnectRepoRequest,
    ConnectedRepositoriesResponse,
    ConnectedRepository,
    GitLabAccessibleRepo,
    RepoCapabilities,
)

log = structlog.get_logger()

router = APIRouter(prefix="/api/v1", tags=["repositories"])


# ── GitLab discovery ────────────────────────────────────────────────────────


@router.get("/gitlab/accessible-repos", response_model=list[GitLabAccessibleRepo])
def list_accessible_repos(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """List every GitLab project the current user has at least Developer access to.
    Marks items already connected to this Mendra instance so the UI can disable them."""
    connected_pids = {
        r.gitlab_project_id for r in db.query(Repository).all() if r.gitlab_project_id
    }

    items: list[GitLabAccessibleRepo] = []
    # Paginate GitLab's response (default 20, we fetch up to 100 per page × 5 pages = 500)
    for page in range(1, 6):
        try:
            resp = httpx.get(
                f"{settings.gitlab_url}/api/v4/projects",
                params={
                    "membership": "true",
                    "min_access_level": 30,  # Developer; required to create webhooks
                    "per_page": 100,
                    "page": page,
                    "order_by": "last_activity_at",
                    "sort": "desc",
                },
                headers={"Authorization": f"Bearer {fresh_access_token(db, user)}"},
                timeout=15,
            )
        except httpx.RequestError as exc:
            log.error("gitlab.list_projects_failed", error=str(exc))
            raise HTTPException(502, f"Could not reach GitLab: {exc}") from exc

        if resp.status_code == 401:
            # The user's token was revoked or expired — force re-login
            raise HTTPException(
                401, "GitLab rejected your token. Please sign in again."
            )
        if resp.status_code != 200:
            raise HTTPException(502, f"GitLab returned {resp.status_code}: {resp.text[:200]}")

        batch = resp.json()
        for proj in batch:
            items.append(
                GitLabAccessibleRepo(
                    gitlab_project_id=proj["id"],
                    name=proj.get("path_with_namespace") or proj.get("name", ""),
                    description=proj.get("description"),
                    default_branch=proj.get("default_branch"),
                    web_url=proj.get("web_url", ""),
                    http_url_to_repo=proj.get("http_url_to_repo", ""),
                    visibility=proj.get("visibility", "private"),
                    last_activity_at=_parse_dt(proj.get("last_activity_at")),
                    already_connected=proj["id"] in connected_pids,
                )
            )
        if len(batch) < 100:
            break  # last page

    return items


# ── connect / disconnect ─────────────────────────────────────────────────────


@router.get("/repositories", response_model=ConnectedRepositoriesResponse)
def list_connected_repos(
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    repos = db.query(Repository).filter(Repository.active.is_(True)).order_by(
        Repository.created_at.desc()
    ).all()
    items = [_to_connected(r) for r in repos]
    return ConnectedRepositoriesResponse(items=items)


@router.post("/repositories/connect", response_model=ConnectedRepository, status_code=201)
def connect_repository(
    body: ConnectRepoRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """Create a Repository row from a GitLab project the user has access to,
    bind it to the current user, and register a webhook on GitLab so future
    pushes/MRs auto-trigger scans."""
    # Verify the user can see this project (and get its real metadata)
    gl = httpx.get(
        f"{settings.gitlab_url}/api/v4/projects/{body.gitlab_project_id}",
        headers={"Authorization": f"Bearer {fresh_access_token(db, user)}"},
        timeout=15,
    )
    if gl.status_code == 404:
        raise HTTPException(404, "Project not found on GitLab (or you lack access)")
    if gl.status_code != 200:
        raise HTTPException(502, f"GitLab returned {gl.status_code}: {gl.text[:200]}")
    proj = gl.json()
    pid = proj["id"]
    url = proj.get("http_url_to_repo") or proj.get("web_url", "")
    name = proj.get("path_with_namespace") or proj.get("name", "")

    # If we already have the Repository, just make sure the user is linked
    repo = db.query(Repository).filter_by(gitlab_project_id=pid).first()
    if repo is None:
        webhook_secret = secrets.token_urlsafe(32)
        repo = Repository(
            name=name,
            url=url,
            gitlab_project_id=pid,
            webhook_secret=webhook_secret,
            active=True,
        )
        db.add(repo)
        db.flush()
        _register_webhook(user, pid, repo.webhook_secret)

    if user not in repo.users:
        repo.users.append(user)
    db.commit()
    db.refresh(repo)
    log.info("repository.connected", repo_id=repo.id, user_id=user.id, pid=pid)
    return _to_connected(repo)


@router.delete("/repositories/{repository_id}", status_code=204)
def disconnect_repository(
    repository_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """Remove the current user from the repo. If the repo has no users left,
    mark it inactive (we keep historical scan data for compliance; a hard delete
    would cascade through Finding/Patch/EventLog which we don't want yet)."""
    repo = db.get(Repository, repository_id)
    if not repo:
        raise HTTPException(404, "Repository not found")

    if user in repo.users:
        repo.users.remove(user)
    if not repo.users:
        repo.active = False
    db.commit()
    log.info("repository.disconnected", repo_id=repository_id, user_id=user.id)
    return None


@router.get("/repositories/{repository_id}/capabilities", response_model=RepoCapabilities)
def repository_capabilities(
    repository_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """What the current user may do on this repo, from their GitLab access level.
    Drives UI gating; the mutation endpoints enforce the same thresholds."""
    repo = db.get(Repository, repository_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    # No GitLab link → nothing to inherit; treat as fully capable (see
    # assert_repo_access). Otherwise ask GitLab with the user's own token.
    from app.core.gitlab_access import OWNER
    level = OWNER if repo.gitlab_project_id is None else gitlab_access_level(
        user, repo.gitlab_project_id, db
    )
    return RepoCapabilities(
        access_level=level,
        can_review=level >= REVIEW_LEVEL,
        can_configure=level >= CONFIGURE_LEVEL,
    )


# ── helpers ──────────────────────────────────────────────────────────────────


def _to_connected(repo: Repository) -> ConnectedRepository:
    first_user = repo.users[0] if repo.users else None
    return ConnectedRepository(
        id=repo.id,
        name=repo.name,
        url=repo.url,
        gitlab_project_id=repo.gitlab_project_id,
        provider=_provider_from_url(repo.url),
        active=repo.active,
        created_at=repo.created_at,
        added_by_username=first_user.username if first_user else None,
    )


def _register_webhook(user: User, project_id: int, secret: str) -> None:
    """Create a webhook on the GitLab project that posts to our /webhooks/gitlab.
    Non-fatal: a 4xx response is logged but the connection still succeeds — the
    user can fix the hook manually from GitLab's UI."""
    try:
        resp = httpx.post(
            f"{settings.gitlab_url}/api/v4/projects/{project_id}/hooks",
            headers={"Authorization": f"Bearer {user.gitlab_access_token}"},
            json={
                "url": f"{settings.webhook_base_url.rstrip('/')}/api/v1/webhooks/gitlab",
                "token": secret,
                "push_events": False,
                "merge_requests_events": True,
                "enable_ssl_verification": False,
            },
            timeout=15,
        )
        if resp.status_code not in (200, 201):
            log.warning(
                "gitlab.webhook_register_failed",
                project_id=project_id,
                status=resp.status_code,
                body=resp.text[:200],
            )
    except httpx.RequestError as exc:
        log.warning("gitlab.webhook_register_error", project_id=project_id, error=str(exc))


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


# Suppress "unused import" lint on timezone — kept for future ISO parsing
_ = timezone
