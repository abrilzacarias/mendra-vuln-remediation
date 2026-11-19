"""Patch detail and pull-request list endpoints."""

from __future__ import annotations

import re

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.api.dashboard import _check_state_for, _humanize_relative  # noqa: F401
from app.api.findings import _patch_to_detail
from app.core.database import get_db
from app.core.gitlab_access import REVIEW_LEVEL, assert_repo_access
from app.core.gitlab_oauth import fresh_access_token
from app.core.telemetry import discard_reason, log_event
from app.models.finding import Finding, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.user import User
from app.vcs.gitlab import GitLabClient
from app.schemas.dashboard import (
    PatchDetail,
    PullRequestDetail,
    PullRequestFixItem,
    PullRequestSummary,
    SeverityCounts,
)

log = structlog.get_logger()

router = APIRouter(prefix="/api/v1", tags=["patches"])


@router.get("/patches/{patch_id}", response_model=PatchDetail)
def get_patch(
    patch_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    return _patch_to_detail(p)


# ── RF-VAL-02 human-review path ─────────────────────────────────────────────


class _DiscardBody(BaseModel):
    reason: str | None = Field(default=None, max_length=1000)


@router.post("/patches/{patch_id}/publish", status_code=202)
def approve_and_publish_patch(
    patch_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer approves a `needs_review` patch for publication, or
    overrides a discarded one ("open it anyway").

    Flips state to `validated` SYNCHRONOUSLY inside this request (so a
    second concurrent click sees the wrong state and gets 409), then
    enqueues the Celery task that opens the GitLab MR.
    """
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    assert_repo_access(user, db.get(Repository, p.finding.repository_id), db, REVIEW_LEVEL)
    previous_state = p.state
    overriding = previous_state in (PatchState.rejected, PatchState.discarded)
    if previous_state != PatchState.needs_review and not overriding:
        raise HTTPException(
            status_code=409,
            detail=f"Patch is in state '{p.state.value}', not 'needs_review'",
        )
    if overriding and not (p.can_fix and p.fixed_code):
        # can_fix=false / LLM failure: there is no code to open an MR with.
        raise HTTPException(status_code=409, detail="Patch has no proposed code to publish")

    override_reason = (discard_reason(db, p) or "") if overriding else None
    p.state = PatchState.validated
    log_event(db, "patch", patch_id, "patch_discard_overridden_by_human" if overriding else "patch_approved_by_human", {
        "actor_user_id": user.id,
        "actor_username": user.username,
    })
    db.commit()

    # Imported inside the handler so the API module stays import-time independent
    # of Celery (keeps test startup fast and lets us mock the task easily).
    from app.worker.tasks import publish_single_patch_task

    try:
        if overriding:
            # The gates did not back this patch, so it can only land as a Draft
            # carrying the discard reason — a human still has to mark it ready.
            publish_single_patch_task.delay(
                patch_id=patch_id, actor_user_id=user.id, draft=True,
                override_reason=override_reason, actor_username=user.username,
                restore_state=previous_state.value,
            )
        else:
            publish_single_patch_task.delay(patch_id=patch_id, actor_user_id=user.id)
    except Exception as exc:
        # Broker is down — roll the state back so the reviewer can retry
        # instead of being stuck with a `validated` patch nobody will touch.
        p.state = previous_state
        log_event(db, "patch", patch_id, "patch_publish_enqueue_failed", {
            "actor_user_id": user.id, "error": str(exc),
        })
        db.commit()
        log.error("patches.publish_enqueue_failed", patch_id=patch_id, error=str(exc))
        raise HTTPException(status_code=503, detail="Could not enqueue publish task") from exc

    return {"status": "queued", "patch_id": patch_id}


@router.post("/patches/{patch_id}/discard", status_code=200)
def discard_patch(
    patch_id: str,
    body: _DiscardBody | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer rejects a `needs_review` patch.

    Reason is optional (D1 decision in Phase 1 item 2 log): we trade richer
    audit data for a lower-friction UX; reviewers can still write one in."""
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    assert_repo_access(user, db.get(Repository, p.finding.repository_id), db, REVIEW_LEVEL)
    if p.state != PatchState.needs_review:
        raise HTTPException(
            status_code=409,
            detail=f"Patch is in state '{p.state.value}', not 'needs_review'",
        )

    reason = (body.reason if body else None) or ""
    p.state = PatchState.discarded
    log_event(db, "patch", patch_id, "patch_discarded_by_human", {
        "actor_user_id": user.id,
        "actor_username": user.username,
        "reason": reason,
    })
    db.commit()
    return {"status": "discarded", "patch_id": patch_id}


class _MergeBody(BaseModel):
    remove_draft: bool = False


_DRAFT_PREFIX = re.compile(r"^\s*(draft:|\[draft\]|\(draft\))\s*", re.IGNORECASE)


@router.post("/patches/{patch_id}/merge", status_code=200)
def merge_patch_mr(
    patch_id: str,
    body: _MergeBody | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer merges the MR Mendra opened, without leaving the dashboard.

    Invariant 2 still holds: the fix lands through its MR and a person triggers
    it. The call uses the reviewer's own OAuth token, not the admin token, so
    GitLab enforces their permissions, protected branches and approval rules,
    and its audit log names the reviewer rather than Mendra.
    """
    p, repo = _patch_with_open_mr(db, patch_id)
    project_id = repo.gitlab_project_id
    mr_iid = p.published_mr_iid
    client = GitLabClient(oauth_token=fresh_access_token(db, user))
    try:
        mr = client.get_merge_request(project_id, mr_iid)
        if mr.get("state") == "merged":
            # Merged in GitLab but the webhook hasn't landed yet.
            _mark_mr_merged(db, repo.id, mr_iid, user)
            return {"status": "merged", "mr_iid": mr_iid}
        if mr.get("state") != "opened":
            raise HTTPException(status_code=409, detail=f"MR !{mr_iid} is {mr.get('state')}")

        if _is_draft(mr):
            # A draft means RF-VAL-02 did not back the patch; un-drafting must be explicit.
            if not (body and body.remove_draft):
                raise HTTPException(
                    status_code=409,
                    detail={"code": "draft", "message": f"MR !{mr_iid} is a draft"},
                )
            _remove_draft(db, client, project_id, mr, repo.id, user)

        client.merge_merge_request(project_id, mr_iid, sha=mr["sha"])
    except httpx.HTTPStatusError as exc:
        raise _gitlab_error(exc, mr_iid) from exc
    except httpx.RequestError as exc:
        log.error("patches.merge_unreachable", patch_id=patch_id, error=str(exc))
        raise HTTPException(status_code=502, detail="GitLab is unreachable") from exc

    _mark_mr_merged(db, repo.id, mr_iid, user)
    return {"status": "merged", "mr_iid": mr_iid}


@router.post("/patches/{patch_id}/ready", status_code=200)
def mark_patch_mr_ready(
    patch_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer promotes a Draft MR to a regular one, without merging.
    Same reviewer-token rule as merge, so GitLab records who vouched for it."""
    p, repo = _patch_with_open_mr(db, patch_id)
    project_id = repo.gitlab_project_id
    mr_iid = p.published_mr_iid
    client = GitLabClient(oauth_token=fresh_access_token(db, user))
    try:
        mr = client.get_merge_request(project_id, mr_iid)
        if mr.get("state") != "opened":
            raise HTTPException(status_code=409, detail=f"MR !{mr_iid} is {mr.get('state')}")
        if _is_draft(mr):
            _remove_draft(db, client, project_id, mr, repo.id, user)
        else:
            # Un-drafted directly in GitLab; just catch the mirror up.
            _set_mr_draft(db, repo.id, mr_iid, False)
            db.commit()
    except httpx.HTTPStatusError as exc:
        raise _gitlab_error(exc, mr_iid) from exc
    except httpx.RequestError as exc:
        log.error("patches.ready_unreachable", patch_id=patch_id, error=str(exc))
        raise HTTPException(status_code=502, detail="GitLab is unreachable") from exc

    return {"status": "ready", "mr_iid": mr_iid}


@router.post("/patches/{patch_id}/close", status_code=200)
def close_patch_mr(
    patch_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer turns the MR down without merging — the in-app equivalent
    of GitLab's Close button, so a Draft a reviewer never wants can be discarded
    from the dashboard. Invariant 2 holds in reverse: nothing lands.

    The branch is left in place (closing is reversible in GitLab), and the patch
    goes to `closed`, which frees false-positive marking again."""
    p, repo = _patch_with_open_mr(db, patch_id)
    project_id = repo.gitlab_project_id
    mr_iid = p.published_mr_iid
    client = GitLabClient(oauth_token=fresh_access_token(db, user))
    try:
        mr = client.get_merge_request(project_id, mr_iid)
        if mr.get("state") == "merged":
            raise HTTPException(status_code=409, detail=f"MR !{mr_iid} is already merged")
        if mr.get("state") == "opened":
            client.update_merge_request(project_id, mr_iid, state_event="close")
    except httpx.HTTPStatusError as exc:
        raise _gitlab_error(exc, mr_iid) from exc
    except httpx.RequestError as exc:
        log.error("patches.close_unreachable", patch_id=patch_id, error=str(exc))
        raise HTTPException(status_code=502, detail="GitLab is unreachable") from exc

    _mark_mr_closed(db, repo.id, mr_iid, user)
    return {"status": "closed", "mr_iid": mr_iid}


@router.post("/patches/{patch_id}/reopen", status_code=200)
def reopen_patch_mr(
    patch_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Human reviewer reopens an MR they (or someone) closed — the inverse of
    `close`. Reopening in GitLab restores the MR as it was, so a Draft comes
    back as a Draft; the patch returns to `published`."""
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    if p.state != PatchState.closed or p.published_mr_iid is None:
        raise HTTPException(
            status_code=409,
            detail=f"Patch is in state '{p.state.value}', it has no closed MR",
        )
    repo = db.get(Repository, p.finding.repository_id)
    if not repo or not repo.gitlab_project_id:
        raise HTTPException(status_code=409, detail="Repository has no GitLab project id")
    assert_repo_access(user, repo, db, REVIEW_LEVEL)

    project_id = repo.gitlab_project_id
    mr_iid = p.published_mr_iid
    client = GitLabClient(oauth_token=fresh_access_token(db, user))
    try:
        mr = client.get_merge_request(project_id, mr_iid)
        if mr.get("state") == "merged":
            raise HTTPException(status_code=409, detail=f"MR !{mr_iid} is already merged")
        if mr.get("state") == "closed":
            mr = client.update_merge_request(project_id, mr_iid, state_event="reopen")
    except httpx.HTTPStatusError as exc:
        raise _gitlab_error(exc, mr_iid) from exc
    except httpx.RequestError as exc:
        log.error("patches.reopen_unreachable", patch_id=patch_id, error=str(exc))
        raise HTTPException(status_code=502, detail="GitLab is unreachable") from exc

    _mark_mr_reopened(db, repo.id, mr_iid, _is_draft(mr), user)
    return {"status": "reopened", "mr_iid": mr_iid}


def _patch_with_open_mr(db: Session, patch_id: str) -> tuple[Patch, Repository]:
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    if p.state != PatchState.published or p.published_mr_iid is None:
        raise HTTPException(
            status_code=409,
            detail=f"Patch is in state '{p.state.value}', it has no open MR",
        )
    repo = db.get(Repository, p.finding.repository_id)
    if not repo or not repo.gitlab_project_id:
        raise HTTPException(status_code=409, detail="Repository has no GitLab project id")
    return p, repo


def _is_draft(mr: dict) -> bool:
    return bool(mr.get("draft") or mr.get("work_in_progress"))


def _remove_draft(
    db: Session, client: GitLabClient, project_id: int, mr: dict, repository_id: str, user: User,
) -> None:
    # GitLab has no draft flag in the API: the status comes from the title prefix.
    client.update_merge_request(project_id, mr["iid"], title=_DRAFT_PREFIX.sub("", mr["title"]))
    for p in _set_mr_draft(db, repository_id, mr["iid"], False):
        log_event(db, "patch", p.id, "patch_draft_removed_by_human", {
            "actor_user_id": user.id, "actor_username": user.username, "mr_iid": mr["iid"],
        })
    db.commit()


def _set_mr_draft(db: Session, repository_id: str, mr_iid: int, draft: bool) -> list[Patch]:
    patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.repository_id == repository_id, Patch.published_mr_iid == mr_iid)
        .all()
    )
    for p in patches:
        p.mr_draft = draft
    return patches


def _gitlab_error(exc: httpx.HTTPStatusError, mr_iid: int) -> HTTPException:
    status = exc.response.status_code
    try:
        message = exc.response.json().get("message") or exc.response.text
    except ValueError:
        message = exc.response.text
    log.warning("patches.merge_rejected", mr_iid=mr_iid, status=status, message=str(message)[:300])
    if status == 401:
        return HTTPException(status_code=401, detail="GitLab session expired, log in again")
    if status == 403:
        return HTTPException(status_code=403, detail=f"GitLab does not allow you to merge !{mr_iid}")
    if status == 409:
        return HTTPException(status_code=409, detail=f"MR !{mr_iid} changed since it was read, review it again")
    if status in (405, 406, 422):
        # Not mergeable: conflicts, failing pipeline, missing approvals, still checking.
        return HTTPException(status_code=409, detail=f"GitLab cannot merge !{mr_iid}: {message}")
    return HTTPException(status_code=502, detail=f"GitLab error {status}")


def _mark_mr_merged(db: Session, repository_id: str, mr_iid: int, user: User) -> None:
    # Same transition as the `merge_request` webhook (webhooks._handle_mr_merged);
    # whichever lands second finds nothing `published` and is a no-op.
    patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.repository_id == repository_id, Patch.published_mr_iid == mr_iid)
        .all()
    )
    for p in patches:
        if p.state != PatchState.published:
            continue
        p.state = PatchState.merged
        # The fix is in the target branch: the finding stops counting as open
        # and feeds the dashboard's resolved-in-30-days figure.
        p.finding.state = FindingState.resolved
        log_event(db, "patch", p.id, "patch_merged_by_human", {
            "actor_user_id": user.id, "actor_username": user.username, "mr_iid": mr_iid,
        })
    db.commit()


def _mark_mr_closed(db: Session, repository_id: str, mr_iid: int, user: User) -> None:
    # Same transition as the `merge_request` webhook (webhooks._handle_mr_closed_or_reopened);
    # whichever lands second finds nothing `published` and is a no-op.
    patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.repository_id == repository_id, Patch.published_mr_iid == mr_iid)
        .all()
    )
    for p in patches:
        if p.state != PatchState.published:
            continue
        p.state = PatchState.closed
        log_event(db, "patch", p.id, "patch_mr_closed_by_human", {
            "actor_user_id": user.id, "actor_username": user.username, "mr_iid": mr_iid,
        })
    db.commit()


def _mark_mr_reopened(db: Session, repository_id: str, mr_iid: int, draft: bool, user: User) -> None:
    # Inverse of _mark_mr_closed; also catches the mr_draft mirror up to GitLab,
    # since a reopened MR comes back with whatever Draft status it had.
    patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.repository_id == repository_id, Patch.published_mr_iid == mr_iid)
        .all()
    )
    for p in patches:
        if p.state != PatchState.closed:
            continue
        p.state = PatchState.published
        p.mr_draft = draft
        log_event(db, "patch", p.id, "patch_mr_reopened_by_human", {
            "actor_user_id": user.id, "actor_username": user.username, "mr_iid": mr_iid,
        })
    db.commit()


_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@router.get("/pull-requests", response_model=list[PullRequestSummary])
def list_pull_requests(
    repository_id: str | None = None,
    state: str = Query("opened", description="opened | merged | closed | all"),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    """List one row per merge request, aggregating Patches that share an MR.

    SCA bumps are batched into a single MR per manifest (one PR with N fixes),
    so returning one row per Patch would show the same MR many times. We group
    on `published_mr_iid` and summarize the group."""
    q = db.query(Patch).join(Finding, Patch.finding_id == Finding.id)
    if repository_id:
        q = q.filter(Finding.repository_id == repository_id)

    if state == "opened":
        q = q.filter(Patch.state == PatchState.published)
    elif state == "merged":
        q = q.filter(Patch.state == PatchState.merged)
    elif state == "closed":
        q = q.filter(Patch.state == PatchState.closed)
    # For "all" we do not filter.

    q = q.order_by(Patch.published_at.desc().nulls_last(), Patch.created_at.desc())

    patches = q.limit(500).all()

    # Group by MR iid. Patches with no mr_iid (edge case: validated but not yet
    # published) each become their own row keyed by patch id so they still show.
    groups: dict[str | int, list[Patch]] = {}
    for p in patches:
        key: str | int = p.published_mr_iid if p.published_mr_iid is not None else f"patch:{p.id}"
        groups.setdefault(key, []).append(p)

    out: list[PullRequestSummary] = []
    for key, group in groups.items():
        anchor = group[0]
        out.append(_summarize_group(key, anchor, group))

    # Keep the newest MRs first
    out.sort(key=lambda s: (s.created_at.timestamp() if s.created_at else 0), reverse=True)
    return out


def _summarize_group(key: str | int, anchor: Patch, group: list[Patch]) -> PullRequestSummary:
    severities = [p.finding.severity.value for p in group if p.finding]
    worst = max(severities, key=lambda s: _SEVERITY_RANK.get(s, 0)) if severities else ""

    files = sorted({p.finding.file_path for p in group if p.finding and p.finding.file_path})
    cwes = sorted({(p.cwe or (p.finding.cwe_id if p.finding else "")) for p in group if p.cwe or (p.finding and p.finding.cwe_id)})

    # Title: single-patch MR keeps its own change_summary; batched MRs get a count-based title.
    if len(group) == 1:
        title = anchor.change_summary or (anchor.finding.message if anchor.finding else "security fix")
    else:
        file_label = files[0] if len(files) == 1 else f"{len(files)} archivos"
        title = f"Bump {len(group)} dependencias vulnerables en {file_label}"

    # Check state: 'ok' if every patch in the group passed its gates; else 'failed'
    check_state = "ok"
    for p in group:
        s = _check_state_for(p)
        if s == "failed":
            check_state = "failed"
            break
        if s == "running" and check_state == "ok":
            check_state = "running"

    return PullRequestSummary(
        mr_iid=anchor.published_mr_iid if isinstance(key, int) else None,
        patch_id=anchor.id,
        title=title,
        severity=worst,
        file_paths=files,
        cwes=cwes,
        fix_count=len(group),
        created_at=anchor.created_at,
        check_state=check_state,
        state=_pr_state(anchor),
    )


def _pr_state(p: Patch) -> str:
    if p.state == PatchState.merged:
        return "merged"
    if p.state == PatchState.closed:
        return "closed"
    return "opened"


@router.get("/pull-requests/{mr_iid}", response_model=PullRequestDetail)
def get_pull_request(
    mr_iid: int,
    repository_id: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    """Detail view for one GitLab MR: every Patch that shares `published_mr_iid`.
    MR iids are only unique per project, so the repository narrows the match."""
    q = db.query(Patch).join(Finding, Patch.finding_id == Finding.id).filter(Patch.published_mr_iid == mr_iid)
    if repository_id:
        q = q.filter(Finding.repository_id == repository_id)
    patches = q.order_by(Patch.created_at.asc()).all()
    if not patches:
        raise HTTPException(status_code=404, detail=f"No patches published to MR #{mr_iid}")

    anchor = patches[0]
    severities = [p.finding.severity.value for p in patches if p.finding]
    worst = max(severities, key=lambda s: _SEVERITY_RANK.get(s, 0)) if severities else ""
    files = sorted({p.finding.file_path for p in patches if p.finding and p.finding.file_path})
    cwes = sorted({(p.cwe or (p.finding.cwe_id if p.finding else "")) for p in patches if p.cwe or (p.finding and p.finding.cwe_id)})

    if len(patches) == 1:
        title = anchor.change_summary or (anchor.finding.message if anchor.finding else "security fix")
    else:
        file_label = files[0] if len(files) == 1 else f"{len(files)} archivos"
        title = f"Bump {len(patches)} dependencias vulnerables en {file_label}"

    # Mendra's bumper names the branch mendra/sca-<slug>-<hash>; the LLM path uses mendra/fix-<id>
    first_file = files[0] if files else ""
    if first_file and len(patches) > 1:
        slug = first_file.replace("/", "_").replace(".", "_")
        branch_hint = f"mendra/sca-{slug}-<hash>"
    else:
        branch_hint = f"mendra/fix-{anchor.id[:8]}"

    severity_breakdown = SeverityCounts()
    bucket = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}
    for p in patches:
        if p.finding:
            key = bucket.get(p.finding.severity.value)
            if key:
                setattr(severity_breakdown, key, getattr(severity_breakdown, key) + 1)

    check_state = "ok"
    for p in patches:
        s = _check_state_for(p)
        if s == "failed":
            check_state = "failed"
            break
        if s == "running" and check_state == "ok":
            check_state = "running"

    fixes = [_patch_to_fix_item(p) for p in patches]

    return PullRequestDetail(
        mr_iid=mr_iid,
        title=title,
        severity=worst,
        state=_pr_state(anchor),
        check_state=check_state,
        fix_count=len(patches),
        file_paths=files,
        cwes=cwes,
        created_at=anchor.created_at,
        published_at=anchor.published_at,
        draft=anchor.mr_draft,
        target_branch=anchor.finding.scan_run.branch if anchor.finding else None,
        web_url=_mr_web_url(anchor, mr_iid),
        branch_hint=branch_hint,
        severity_breakdown=severity_breakdown,
        fixes=fixes,
    )


def _patch_to_fix_item(p: Patch) -> PullRequestFixItem:
    raw = (p.finding.raw_output or {}) if p.finding else {}
    return PullRequestFixItem(
        patch_id=p.id,
        finding_id=p.finding_id,
        cwe=p.cwe or (p.finding.cwe_id if p.finding else "") or "",
        severity=p.finding.severity.value if p.finding else "",
        change_summary=p.change_summary or "",
        file_path=p.finding.file_path if p.finding else "",
        pkg_name=raw.get("PkgName"),
        installed_version=raw.get("InstalledVersion"),
        fixed_version=raw.get("FixedVersion"),
        val01_compiles=p.val01_compiles,
        val01_tests_pass=p.val01_tests_pass,
        gate02_rule_cleared=p.gate02_rule_cleared,
        confidence=p.confidence or 0.0,
    )


def _mr_web_url(anchor: Patch, mr_iid: int) -> str | None:
    """Browser-facing MR link. The repo URL is the clone URL (internal host,
    maybe a deploy token), so only its project path is reused."""
    from urllib.parse import urlparse

    from app.core.config import settings

    repo = anchor.finding.scan_run.repository if anchor.finding else None
    if not repo:
        return None
    path = urlparse(repo.url).path.strip("/").removesuffix(".git")
    return f"{settings.gitlab_public_url.rstrip('/')}/{path}/-/merge_requests/{mr_iid}" if path else None
