"""GitLab webhook receiver (RF-WHK-01, RF-WHK-02).

Analysis is NEVER done inside the request — the handler enqueues a Celery task
and returns 202 immediately. The token is verified with constant-time compare.
"""

import secrets
from datetime import datetime, timezone

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.telemetry import log_event
from app.models.finding import Finding
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.scan_run import ScanRun
from app.worker.tasks import create_queued_scan_run, delete_scan_run, scan_repository_task

log = structlog.get_logger()
router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])


@router.post("/gitlab", status_code=status.HTTP_202_ACCEPTED)
async def gitlab_webhook(
    request: Request,
    x_gitlab_token: str | None = Header(default=None, alias="X-Gitlab-Token"),
    x_gitlab_event: str | None = Header(default=None, alias="X-Gitlab-Event"),
    db: Session = Depends(get_db),
):
    payload = await request.json()
    project = payload.get("project") or {}
    gitlab_project_id = project.get("id")
    if not gitlab_project_id:
        raise HTTPException(status_code=400, detail="Missing project.id in payload")

    repo = db.query(Repository).filter_by(gitlab_project_id=gitlab_project_id).first()
    if not repo:
        log.warning("webhook.unknown_project", gitlab_project_id=gitlab_project_id)
        raise HTTPException(status_code=404, detail="Repository not registered")

    if not _verify_token(repo.webhook_secret, x_gitlab_token):
        log_event(db, "repository", repo.id, "webhook_rejected", {
            "reason": "invalid_token", "gitlab_event": x_gitlab_event,
        })
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid webhook token")

    gl_event = (x_gitlab_event or payload.get("object_kind") or "").lower()
    log.info("webhook.received", gitlab_event=gl_event, repository_id=repo.id)

    if gl_event in ("merge request hook", "merge_request"):
        task_id = _handle_merge_request(repo, project, payload, db)
    elif gl_event in ("push hook", "push"):
        task_id = _handle_push(repo, project, payload, db)
    else:
        log.info("webhook.ignored", gitlab_event=gl_event)
        return {"status": "ignored", "event": gl_event}

    log_event(db, "repository", repo.id, "webhook_accepted", {
        "event": gl_event, "task_id": task_id,
    })
    db.commit()
    return {"status": "queued", "task_id": task_id}


def _verify_token(expected: str | None, received: str | None) -> bool:
    if not expected or not received:
        return False
    return secrets.compare_digest(expected, received)


def _handle_merge_request(repo: Repository, project: dict, payload: dict, db: Session) -> str:
    attrs = payload.get("object_attributes") or {}
    action = attrs.get("action")

    if action == "merge":
        return _handle_mr_merged(repo, attrs, db)

    if action not in ("open", "reopen", "update"):
        log.info("webhook.mr_action_ignored", action=action)
        return ""

    if repo.configuration and not repo.configuration.scan_on_pr:
        log.info("webhook.pr_scans_disabled", repository_id=repo.id)
        return ""

    last_commit = attrs.get("last_commit") or {}
    commit_sha = last_commit.get("id")
    source_branch = attrs.get("source_branch")
    mr_iid = attrs.get("iid")
    if not (commit_sha and source_branch and mr_iid):
        raise HTTPException(status_code=400, detail="Incomplete merge_request payload")

    # Prevent feedback loop: never scan branches we created ourselves.
    if source_branch.startswith("mendra/"):
        log.info("webhook.self_authored_mr_ignored", source_branch=source_branch, mr_iid=mr_iid)
        return ""

    # Dedupe: GitLab fires an MR 'update' webhook for many non-content events
    # (label change, assignee, close, etc.). Only scan when the commit sha is
    # new to this repository.
    if _already_scanned(db, repo.id, commit_sha):
        log.info("webhook.commit_already_scanned", commit_sha=commit_sha, mr_iid=mr_iid)
        return ""

    # Capture the moment the webhook request arrived — this is what cycle-time
    # measures from (thesis §3.4). Must happen BEFORE Celery pickup, which is
    # async and adds measurable latency.
    received_at = datetime.now(timezone.utc)
    scan_run_id = _enqueue_scan(
        db, repo, commit_sha, source_branch,
        triggered_by="webhook_merge_request",
        received_at=received_at,
        mr_context={
            "gitlab_project_id": project.get("id"),
            "merge_request_iid": mr_iid,
        },
    )
    return scan_run_id or ""


def _handle_mr_merged(repo: Repository, attrs: dict, db: Session) -> str:
    """RF-VAL-02 closure: an MR Mendra opened was merged.

    Flip every Patch sharing `published_mr_iid` to `merged`. We match by
    (repo, mr_iid) because `published_mr_iid` is only unique within a repo.
    """
    mr_iid = attrs.get("iid")
    if not mr_iid:
        raise HTTPException(status_code=400, detail="Incomplete merge_request payload")

    patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.repository_id == repo.id, Patch.published_mr_iid == mr_iid)
        .all()
    )
    if not patches:
        log.info("webhook.mr_merged_no_patches", mr_iid=mr_iid, repository_id=repo.id)
        return ""

    for p in patches:
        if p.state != PatchState.published:
            # Only published patches can transition to merged. Skip anything
            # else (already-merged, rejected, etc.) so we never regress a terminal state.
            continue
        p.state = PatchState.merged
        log_event(db, "patch", p.id, "patch_merged_in_gitlab", {
            "mr_iid": mr_iid, "repository_id": repo.id,
        })
    db.commit()
    log.info("webhook.mr_merged", mr_iid=mr_iid, repository_id=repo.id, count=len(patches))
    return ""


def _handle_push(repo: Repository, project: dict, payload: dict, db: Session) -> str:
    if repo.configuration and not repo.configuration.scan_on_push:
        log.info("webhook.push_scans_disabled", repository_id=repo.id)
        return ""

    commit_sha = payload.get("after")
    ref = payload.get("ref", "")
    branch = ref.replace("refs/heads/", "") if ref.startswith("refs/heads/") else ref
    if not commit_sha or commit_sha == "0" * 40:  # branch deletion
        return ""

    if branch.startswith("mendra/"):
        log.info("webhook.self_authored_push_ignored", branch=branch)
        return ""

    if _already_scanned(db, repo.id, commit_sha):
        log.info("webhook.commit_already_scanned", commit_sha=commit_sha, branch=branch)
        return ""

    received_at = datetime.now(timezone.utc)
    scan_run_id = _enqueue_scan(
        db, repo, commit_sha, branch,
        triggered_by="webhook_push",
        received_at=received_at,
    )
    return scan_run_id or ""


def _enqueue_scan(
    db: Session,
    repo: Repository,
    commit_sha: str,
    branch: str,
    triggered_by: str,
    received_at: datetime,
    mr_context: dict | None = None,
) -> str | None:
    """Create a `queued` ScanRun and enqueue the Celery task.

    Returns the scan_run_id on success. Returns None when the DB rejects the
    insert because another webhook won the race (IntegrityError on the unique
    constraint) — the response is idempotent: the first webhook wins, the
    second gets a 202 without duplicate work. If Celery.delay() itself fails,
    the half-created ScanRun is deleted so we never leave a ghost `queued`
    row with no task behind it.
    """
    try:
        scan_run_id = create_queued_scan_run(
            db,
            repository_id=repo.id,
            commit_sha=commit_sha,
            branch=branch,
            triggered_by=triggered_by,
            received_at=received_at,
        )
    except IntegrityError:
        db.rollback()  # release the aborted transaction so the next request can use `db`
        log.info(
            "webhook.race_resolved",
            commit_sha=commit_sha,
            branch=branch,
            resolution="another webhook already queued this commit",
        )
        return None

    try:
        scan_repository_task.delay(
            repository_id=repo.id,
            repo_url=repo.url,
            commit_sha=commit_sha,
            branch=branch,
            triggered_by=triggered_by,
            received_at=received_at.isoformat(),
            scan_run_id=scan_run_id,
            mr_context=mr_context,
        )
    except Exception as exc:
        # Celery broker unreachable (Redis down, etc.) → roll back the row so
        # the next webhook for this commit can create it cleanly.
        log.error("webhook.enqueue_failed", scan_run_id=scan_run_id, error=str(exc))
        delete_scan_run(db, scan_run_id)
        raise HTTPException(status_code=503, detail="Could not enqueue scan task")
    return scan_run_id


def _already_scanned(db: Session, repository_id: str, commit_sha: str) -> bool:
    """Return True if we have a scan_run row for this (repo, commit) already."""
    existing = (
        db.query(ScanRun)
        .filter_by(repository_id=repository_id, commit_sha=commit_sha)
        .first()
    )
    return existing is not None
