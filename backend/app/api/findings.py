"""Findings list + detail endpoints — power RF-PAN-02 (filterable list) and the
finding detail page used by the Mendra dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, object_session

from app.api.auth import current_user
from app.api.dashboard import _humanize_relative  # reuse Spanish relative time
from app.core.cwe import cwe_display_name
from app.core.database import get_db
from app.core.gitlab_access import REVIEW_LEVEL, assert_repo_access
from app.core.owasp import OWASP_CATEGORIES, classify_cwe
from app.core.telemetry import discard_reason, log_event
from app.models.event_log import EventLog
from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.user import User
from app.schemas.dashboard import (
    EventLogEntry,
    FindingDetail,
    FindingListItem,
    FindingListResponse,
    FindingPatchSummary,
    PatchDetail,
    SastCategoriesResponse,
    SastCategory,
    SeverityCounts,
)

router = APIRouter(prefix="/api/v1", tags=["findings"])


_SEVERITY_LOOKUP = {
    "critical": FindingSeverity.critical,
    "high": FindingSeverity.high,
    "medium": FindingSeverity.medium,
    "low": FindingSeverity.low,
    "info": FindingSeverity.info,
}

_ENGINE_LOOKUP: dict[str, list[FindingEngine]] = {
    # SAST in the UI means "code-level findings": Semgrep + Gitleaks. These
    # share the OWASP-category view and the same mental model (per-file, per-CWE).
    "SAST": [FindingEngine.semgrep, FindingEngine.gitleaks],
    "SCA": [FindingEngine.trivy],
    "SECRETS": [FindingEngine.gitleaks],
}


@router.get("/findings", response_model=FindingListResponse)
def list_findings(
    repository_id: str | None = None,
    severity: str | None = Query(None, description="critical|high|medium|low|info"),
    engine: str | None = Query(None, description="SAST|SCA|SECRETS"),
    owasp_category: str | None = Query(None, description="A01..A10 or A00"),
    patch_state: str | None = Query(None, description="none|proposed|validated|published"),
    search: str | None = None,
    sort_by: str = Query("severity", description="severity|recent"),
    false_positives: bool = Query(False, description="list findings ruled false positive instead of open ones"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    q = db.query(Finding)
    if repository_id:
        q = q.filter(Finding.repository_id == repository_id)

    # Open findings by default; the false-positive view is the only way back to
    # findings a reviewer ruled out, so it gets its own switch.
    if false_positives:
        q = q.filter(Finding.state == FindingState.false_positive)
    else:
        q = q.filter(Finding.state.in_([FindingState.pending, FindingState.referred_to_review]))

    if severity:
        sev_enum = _SEVERITY_LOOKUP.get(severity.lower())
        if sev_enum:
            q = q.filter(Finding.severity == sev_enum)
    if engine:
        engs = _ENGINE_LOOKUP.get(engine.upper())
        if engs:
            q = q.filter(Finding.engine.in_(engs))
    if search:
        like = f"%{search}%"
        q = q.filter(
            or_(
                Finding.message.ilike(like),
                Finding.file_path.ilike(like),
                Finding.rule_id.ilike(like),
                Finding.cwe_id.ilike(like),
            )
        )


    if sort_by == "recent":
        q = q.order_by(Finding.created_at.desc())
    else:
        q = q.order_by(Finding.severity.asc(), Finding.created_at.desc())

    # OWASP category filter is applied before pagination; it needs the python-level
    # classifier so we can't push it into SQL cleanly.
    if owasp_category:
        wanted = owasp_category.upper()
        all_items = q.all()
        filtered = [f for f in all_items if classify_cwe(f.cwe_id) == wanted]
        total = len(filtered)
        start = (page - 1) * page_size
        items = filtered[start : start + page_size]
    else:
        total = q.count()
        items = q.offset((page - 1) * page_size).limit(page_size).all()
    out = [_finding_to_list_item(f) for f in items]

    # patch_state filter is cheapest to apply post-query
    if patch_state:
        out = [i for i in out if _patch_state_matches(i.patch.state, patch_state)]

    return FindingListResponse(items=out, total=total, page=page, page_size=page_size)


@router.get("/findings/sast-categories", response_model=SastCategoriesResponse)
def sast_categories(
    repository_id: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    """Group open SAST (Semgrep) + secret (Gitleaks) findings into OWASP Top 10 buckets."""
    q = db.query(Finding).filter(
        Finding.engine.in_([FindingEngine.semgrep, FindingEngine.gitleaks]),
        Finding.state.in_([FindingState.pending, FindingState.referred_to_review]),
    )
    if repository_id:
        q = q.filter(Finding.repository_id == repository_id)
    findings = q.all()

    buckets: dict[str, list[Finding]] = {k: [] for k in OWASP_CATEGORIES.keys()}
    for f in findings:
        buckets[classify_cwe(f.cwe_id)].append(f)

    categories: list[SastCategory] = []
    # Keep OWASP's A01..A10 order; put A00 last so it reads naturally.
    ordered_keys = [k for k in OWASP_CATEGORIES if k != "A00"] + ["A00"]
    for key in ordered_keys:
        group = buckets.get(key, [])
        if not group:
            continue
        tag, label = OWASP_CATEGORIES[key]
        severities = _severity_counts_for(group)
        cwes = sorted({f.cwe_id for f in group if f.cwe_id})
        categories.append(
            SastCategory(
                key=key, tag=tag, label=label, total=len(group),
                severities=severities, cwes=cwes,
            )
        )

    return SastCategoriesResponse(
        repository_id=repository_id,
        total=len(findings),
        categories=categories,
    )


def _severity_counts_for(group: list[Finding]) -> SeverityCounts:
    sc = SeverityCounts()
    mapping = {
        FindingSeverity.critical: "critical",
        FindingSeverity.high: "high",
        FindingSeverity.medium: "medium",
        FindingSeverity.low: "low",
        FindingSeverity.info: "info",
    }
    for f in group:
        key = mapping.get(f.severity)
        if key:
            setattr(sc, key, getattr(sc, key) + 1)
    return sc


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")

    base = _finding_to_list_item(f).model_dump()

    latest_patch = (
        db.query(Patch)
        .filter(Patch.finding_id == f.id)
        .order_by(Patch.created_at.desc())
        .first()
    )

    history = (
        db.query(EventLog)
        .filter(
            or_(
                (EventLog.entity_type == "finding") & (EventLog.entity_id == f.id),
                (EventLog.entity_type == "patch")
                & (EventLog.entity_id.in_([p.id for p in f.patches]))
                if f.patches
                else False,
            )
        )
        .order_by(EventLog.created_at.desc())
        .limit(20)
        .all()
    )

    return FindingDetail(
        **base,
        repository_id=f.repository_id,
        scan_run_id=f.scan_run_id,
        branch=f.scan_run.branch if f.scan_run else None,
        target_branch=f.scan_run.target_branch if f.scan_run else None,
        false_positive=f.state == FindingState.false_positive,
        code_snippet=None,  # not persisted; worker reads from a tmpdir that is cleaned
        code_snippet_start=max(1, f.start_line - 4),
        history=[
            EventLogEntry(event_type=e.event_type, created_at=e.created_at, payload=e.payload or {})
            for e in history
        ],
        latest_patch=_patch_to_detail(latest_patch) if latest_patch else None,
    )


class _FalsePositiveBody(BaseModel):
    reason: str | None = Field(default=None, max_length=1000)


@router.post("/findings/{finding_id}/false-positive", status_code=200)
def mark_false_positive(
    finding_id: str,
    body: _FalsePositiveBody | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """Reviewer verdict: the engine was wrong. Every finding with the same
    fingerprint in the repo takes the verdict, and RF-GATE-01 keeps later
    scans of that code away from the LLM."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    assert_repo_access(user, db.get(Repository, f.repository_id), db, REVIEW_LEVEL)
    if any(p.state == PatchState.published for p in f.patches):
        # The MR would stay open in GitLab, contradicting the verdict.
        raise HTTPException(status_code=409, detail="Close the open MR in GitLab before marking it a false positive")

    for same in _same_fingerprint(db, f):
        same.state = FindingState.false_positive
    log_event(db, "finding", f.id, "finding_marked_false_positive", {
        "actor_user_id": user.id, "actor_username": user.username,
        "reason": (body.reason if body else None) or "",
    })
    db.commit()
    return {"status": "false_positive", "finding_id": f.id}


@router.delete("/findings/{finding_id}/false-positive", status_code=200)
def unmark_false_positive(
    finding_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    assert_repo_access(user, db.get(Repository, f.repository_id), db, REVIEW_LEVEL)
    if f.state != FindingState.false_positive:
        raise HTTPException(status_code=409, detail="Finding is not marked as a false positive")

    for same in _same_fingerprint(db, f):
        if same.state == FindingState.false_positive:
            same.state = FindingState.referred_to_review if same.patches else FindingState.pending
    log_event(db, "finding", f.id, "finding_unmarked_false_positive", {
        "actor_user_id": user.id, "actor_username": user.username,
    })
    db.commit()
    return {"status": "open", "finding_id": f.id}


def _same_fingerprint(db: Session, f: Finding) -> list[Finding]:
    if not f.fingerprint:
        return [f]
    return (
        db.query(Finding)
        .filter(Finding.repository_id == f.repository_id, Finding.fingerprint == f.fingerprint)
        .all()
    )


# ── helpers ──────────────────────────────────────────────────────────────


def _finding_to_list_item(f: Finding) -> FindingListItem:
    raw = f.raw_output or {}
    return FindingListItem(
        id=f.id,
        engine=f.engine.value,
        rule_id=f.rule_id,
        cwe_id=f.cwe_id,
        cwe_name=f.cwe_name or cwe_display_name(f.cwe_id),
        severity=f.severity.value,
        message=f.message,
        file_path=f.file_path,
        start_line=f.start_line,
        end_line=f.end_line,
        language=f.language,
        pkg_name=raw.get("PkgName"),
        installed_version=raw.get("InstalledVersion"),
        fixed_version=raw.get("FixedVersion"),
        created_at=f.created_at,
        detected_label=_humanize_relative(f.created_at),
        remediation_skip_reason=f.remediation_skip_reason,
        patch=_patch_state_summary(f),
    )


def _patch_state_summary(f: Finding) -> FindingPatchSummary:
    latest = sorted(f.patches, key=lambda p: p.created_at, reverse=True) if f.patches else []
    if not latest:
        return FindingPatchSummary(state="none")
    p = latest[0]
    return FindingPatchSummary(
        state=p.state.value, mr_iid=p.published_mr_iid, draft=p.mr_draft,
        duplicate=p.superseded_by_patch_id is not None,
    )


def _patch_state_matches(summary_state: str, filter_value: str) -> bool:
    fv = filter_value.lower()
    if fv in ("none", "no_patch", "sin_parche"):
        return summary_state in ("none", "rejected", "discarded")
    return summary_state == fv


def _patch_to_detail(p: Patch) -> PatchDetail:
    return PatchDetail(
        id=p.id,
        finding_id=p.finding_id,
        state=p.state.value,
        can_fix=p.can_fix,
        cwe=p.cwe or "",
        explanation=p.explanation or "",
        fixed_code=p.fixed_code or "",
        original_unit=p.original_unit,
        change_summary=p.change_summary or "",
        confidence=p.confidence or 0.0,
        residual_risk=p.residual_risk or "",
        llm_model=p.llm_model or "",
        unit_start_line=p.unit_start_line or 0,
        unit_end_line=p.unit_end_line or 0,
        val01_compiles=p.val01_compiles,
        val01_tests_pass=p.val01_tests_pass,
        val01_error=p.val01_error,
        gate02_rule_cleared=p.gate02_rule_cleared,
        gate02_diff_in_scope=p.gate02_diff_in_scope,
        gate02_out_of_scope_paths=p.gate02_out_of_scope_paths,
        discard_reason=discard_reason(session, p) if (session := object_session(p)) else None,
        published_mr_iid=p.published_mr_iid,
        mr_draft=p.mr_draft,
        duplicate_of_finding_id=_original_finding_id(session, p),
        published_at=p.published_at,
        created_at=p.created_at,
    )


def _original_finding_id(session: Session | None, p: Patch) -> str | None:
    # RF-GATE-01 duplicates carry no code of their own; the dashboard sends the
    # reviewer to the finding whose patch actually holds the fix.
    if not session or not p.superseded_by_patch_id:
        return None
    original = session.get(Patch, p.superseded_by_patch_id)
    return original.finding_id if original else None
