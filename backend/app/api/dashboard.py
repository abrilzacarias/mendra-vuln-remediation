"""Dashboard summary endpoint — the hub data shown on /dashboard."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.core.database import get_db
from app.models.finding import Finding, FindingSeverity, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.scan_run import ScanRun
from app.models.user import User
from app.schemas.dashboard import (
    DashboardSummary,
    OpenPrSummary,
    ScanRunSummary,
    SeverityCounts,
    TrendPoint,
)

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard", response_model=DashboardSummary)
def get_dashboard(
    repository_id: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    repo = _resolve_repo(db, repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="No repository registered")

    now = datetime.now(timezone.utc)
    thirty_days_ago = now - timedelta(days=30)

    # Open findings (anything not resolved or discarded)
    open_findings = (
        db.query(Finding)
        .filter(
            Finding.repository_id == repo.id,
            Finding.state.in_([FindingState.pending, FindingState.referred_to_review]),
        )
        .order_by(Finding.created_at.desc())
        .all()
    )
    severity_counts = _severity_counts(open_findings)
    # SAST in the UI covers code-level findings — both Semgrep and Gitleaks —
    # matching the sast-categories endpoint and the sidebar's "Hallazgos SAST" view.
    sast_count = sum(1 for f in open_findings if f.engine.value in ("semgrep", "gitleaks"))
    sca_count = sum(1 for f in open_findings if f.engine.value == "trivy")

    # Open PRs = patches that got published but have no observed "merged" event yet.
    open_patches = (
        db.query(Patch)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(
            Finding.repository_id == repo.id,
            Patch.state == PatchState.published,
            Patch.published_mr_iid.isnot(None),
        )
        .order_by(Patch.published_at.desc())
        .all()
    )
    pr_check_breakdown = Counter({"ok": 0, "running": 0, "failed": 0})
    for p in open_patches:
        pr_check_breakdown[_check_state_for(p)] += 1
    open_prs = [_patch_to_pr_summary(p) for p in open_patches[:5]]

    # Resolved last 30 days
    resolved_30d = (
        db.query(func.count(Finding.id))
        .filter(
            Finding.repository_id == repo.id,
            Finding.state == FindingState.resolved,
            Finding.updated_at >= thirty_days_ago,
        )
        .scalar()
        or 0
    )

    # Median detection → PR time (only for patches that got published)
    median_dt = _median_detection_to_pr(db, repo.id)

    # 30-day findings trend
    trend = _findings_trend(db, repo.id, days=30, now=now)

    recent_runs = _recent_runs(db, repo.id, limit=5)
    last_scan = recent_runs[0] if recent_runs else None

    health = _health_score(severity_counts, open_patches, resolved_30d)

    return DashboardSummary(
        repository_id=repo.id,
        repository_name=repo.name,
        repository_url=repo.url,
        provider=_provider_from_url(repo.url),
        health_score=health,
        health_score_delta_30d=6,  # placeholder until we store historic snapshots
        open_findings=severity_counts,
        open_findings_total=severity_counts.total,
        sast_count=sast_count,
        sca_count=sca_count,
        open_pr_count=len(open_patches),
        pr_check_breakdown=dict(pr_check_breakdown),
        resolved_30d=resolved_30d,
        median_detection_to_pr_seconds=median_dt,
        trend_30d=trend,
        open_prs=open_prs,
        recent_runs=recent_runs,
        last_scan=last_scan,
    )


# ── helpers ──────────────────────────────────────────────────────────────


def _resolve_repo(db: Session, repository_id: str | None) -> Repository | None:
    if repository_id:
        return db.get(Repository, repository_id)
    # Fallback: first registered repo (demo mode when the sidebar has one repo)
    return db.query(Repository).order_by(Repository.created_at.asc()).first()


def _severity_counts(findings: list[Finding]) -> SeverityCounts:
    counts = SeverityCounts()
    bucket = {
        FindingSeverity.critical: "critical",
        FindingSeverity.high: "high",
        FindingSeverity.medium: "medium",
        FindingSeverity.low: "low",
        FindingSeverity.info: "info",
    }
    for f in findings:
        key = bucket.get(f.severity)
        if key:
            setattr(counts, key, getattr(counts, key) + 1)
    return counts


def _check_state_for(patch: Patch) -> str:
    """Rough proxy: a patch has 'ok' checks when all its validation signals passed."""
    if patch.gate02_rule_cleared is False or patch.val01_compiles is False:
        return "failed"
    if patch.val01_tests_pass is False:
        return "failed"
    if patch.val01_compiles is None:
        return "running"
    return "ok"


def _patch_to_pr_summary(p: Patch) -> OpenPrSummary:
    return OpenPrSummary(
        patch_id=p.id,
        mr_iid=p.published_mr_iid,
        title=p.change_summary or "security fix",
        cwe=p.cwe or None,
        severity=p.finding.severity.value if p.finding else "",
        detected_label=_humanize_relative(p.created_at),
        check_state=_check_state_for(p),
    )


def _median_detection_to_pr(db: Session, repo_id: str) -> int | None:
    """Cycle-time anchor is scan_run.received_at (webhook arrival) when present,
    else scan_run.started_at (Celery pickup), else finding.created_at (legacy).
    Same logic as metrics.py::_cycle_time_anchor — kept in sync by construction."""
    rows = (
        db.query(
            ScanRun.received_at, ScanRun.started_at, Finding.created_at, Patch.published_at,
        )
        .join(Finding, Finding.scan_run_id == ScanRun.id)
        .join(Patch, Patch.finding_id == Finding.id)
        .filter(
            Finding.repository_id == repo_id,
            Patch.published_at.isnot(None),
        )
        .all()
    )
    if not rows:
        return None

    def _utc(dt):
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    deltas = []
    for received_at, started_at, created_at, published_at in rows:
        anchor = received_at or started_at or created_at
        if anchor is None:
            continue
        deltas.append((_utc(published_at) - _utc(anchor)).total_seconds())
    if not deltas:
        return None
    deltas.sort()
    mid = len(deltas) // 2
    return int(deltas[mid] if len(deltas) % 2 else (deltas[mid - 1] + deltas[mid]) / 2)


def _findings_trend(db: Session, repo_id: str, days: int, now: datetime) -> list[TrendPoint]:
    """Daily snapshot of open-finding counts over the window.
    For each day in the window, counts findings created on-or-before that day
    and NOT resolved/discarded on-or-before that day."""
    created_rows = (
        db.query(Finding.created_at, Finding.updated_at, Finding.state)
        .filter(Finding.repository_id == repo_id)
        .all()
    )
    counts_by_day: dict[str, int] = defaultdict(int)
    for i in range(days + 1):
        day = (now - timedelta(days=days - i)).date()
        open_count = 0
        for created, updated, state in created_rows:
            if created.date() > day:
                continue
            # If currently resolved/discarded AND it was closed on-or-before this day, skip
            if state in (FindingState.resolved, FindingState.discarded) and updated.date() <= day:
                continue
            open_count += 1
        counts_by_day[day.isoformat()] = open_count

    return [TrendPoint(date=d, open_findings=c) for d, c in sorted(counts_by_day.items())]


def _recent_runs(db: Session, repo_id: str, limit: int) -> list[ScanRunSummary]:
    runs = (
        db.query(ScanRun)
        .filter(ScanRun.repository_id == repo_id)
        .order_by(ScanRun.started_at.desc())
        .limit(limit)
        .all()
    )
    return [_run_to_summary(r) for r in runs]


def _run_to_summary(r: ScanRun) -> ScanRunSummary:
    duration = ""
    if r.finished_at and r.started_at:
        total_s = int((r.finished_at - r.started_at).total_seconds())
        minutes, seconds = divmod(total_s, 60)
        duration = f"{minutes} m {seconds:02d} s"
    finding_count = len(r.findings) if r.findings else 0
    return ScanRunSummary(
        id=r.id,
        commit_sha=r.commit_sha,
        branch=r.branch,
        started_at=r.started_at,
        finished_at=r.finished_at,
        status=r.status.value if hasattr(r.status, "value") else str(r.status),
        finding_count=finding_count,
        duration_label=duration or "—",
    )


def _health_score(sev: SeverityCounts, patches: list[Patch], resolved: int) -> int:
    """Simple heuristic: start at 100, subtract weighted penalties for open findings,
    bonus for resolved. Clamped to [0, 100]."""
    penalty = sev.critical * 10 + sev.high * 4 + sev.medium * 1 + sev.low * 0.2
    reward = min(resolved, 50) * 0.2 + min(len(patches), 10) * 1
    score = int(100 - penalty + reward)
    return max(0, min(100, score))


def _provider_from_url(url: str) -> str:
    """Infer the VCS provider from the clone URL.
    Self-hosted GitLab appears as "gitlab" in the hostname (compose service name)
    or as "gitlab.*" on a real deployment, so a substring check is enough."""
    u = (url or "").lower()
    if "github.com" in u or "github" in u:
        return "GitHub"
    if "bitbucket" in u:
        return "Bitbucket"
    if "gitlab" in u:
        return "GitLab"
    return "Git"


def _humanize_relative(when: datetime) -> str:
    now = datetime.now(timezone.utc)
    # SQLite returns naive datetimes; coerce to UTC so arithmetic with aware `now` works.
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    delta = now - when
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return "hace unos segundos"
    if seconds < 3600:
        return f"hace {seconds // 60} min"
    if seconds < 86400:
        return f"hace {seconds // 3600} h"
    days = seconds // 86400
    return "ayer" if days == 1 else f"hace {days} d"


