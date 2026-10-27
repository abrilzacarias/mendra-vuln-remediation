"""Patch detail and pull-request list endpoints."""

from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.api.dashboard import _check_state_for, _humanize_relative  # noqa: F401
from app.api.findings import _patch_to_detail
from app.core.database import get_db
from app.core.telemetry import log_event
from app.models.finding import Finding
from app.models.patch import Patch, PatchState
from app.models.user import User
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
    """Human reviewer approves a `needs_review` patch for publication.

    Flips state to `validated` SYNCHRONOUSLY inside this request (so a
    second concurrent click sees the wrong state and gets 409), then
    enqueues the Celery task that opens the GitLab MR.
    """
    p = db.get(Patch, patch_id)
    if not p:
        raise HTTPException(status_code=404, detail="Patch not found")
    if p.state != PatchState.needs_review:
        raise HTTPException(
            status_code=409,
            detail=f"Patch is in state '{p.state.value}', not 'needs_review'",
        )

    p.state = PatchState.validated
    log_event(db, "patch", patch_id, "patch_approved_by_human", {
        "actor_user_id": user.id,
        "actor_username": user.username,
    })
    db.commit()

    # Imported inside the handler so the API module stays import-time independent
    # of Celery (keeps test startup fast and lets us mock the task easily).
    from app.worker.tasks import publish_single_patch_task

    try:
        publish_single_patch_task.delay(patch_id=patch_id, actor_user_id=user.id)
    except Exception as exc:
        # Broker is down — roll the state back so the reviewer can retry
        # instead of being stuck with a `validated` patch nobody will touch.
        p.state = PatchState.needs_review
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
        q = q.filter(Patch.state == PatchState.rejected)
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
    if p.state in (PatchState.rejected, PatchState.discarded):
        return "closed"
    return "opened"


@router.get("/pull-requests/{mr_iid}", response_model=PullRequestDetail)
def get_pull_request(
    mr_iid: int,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    """Detail view for one GitLab MR: every Patch that shares `published_mr_iid`."""
    patches = (
        db.query(Patch)
        .filter(Patch.published_mr_iid == mr_iid)
        .order_by(Patch.created_at.asc())
        .all()
    )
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
