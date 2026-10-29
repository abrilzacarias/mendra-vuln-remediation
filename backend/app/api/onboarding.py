"""Setup wizard: verifies a connected repository end to end and runs its first
scan on the default branch.

Endpoints:
  GET  /api/v1/repositories/{id}/health          live checks of every hop a scan needs
  POST /api/v1/repositories/{id}/initial-scan    scan the default branch's HEAD
  GET  /api/v1/scans/{scan_run_id}/progress      status + counts for the wizard
"""

from __future__ import annotations

import shutil
import time
from datetime import datetime, timezone

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.api.webhooks import _enqueue_scan
from app.core.config import settings
from app.core.database import get_db
from app.core.gitlab_oauth import fresh_access_token
from app.models.finding import Finding
from app.models.patch import Patch
from app.models.repository import Repository
from app.models.scan_run import ScanRun
from app.models.user import User
from app.worker.celery_app import celery_app

log = structlog.get_logger()

router = APIRouter(prefix="/api/v1", tags=["onboarding"], dependencies=[Depends(current_user)])


class HealthCheck(BaseModel):
    key: str
    ok: bool
    detail: str


class HealthResponse(BaseModel):
    checks: list[HealthCheck]


class InitialScanResponse(BaseModel):
    scan_run_id: str
    branch: str
    commit_sha: str


class ScanProgress(BaseModel):
    status: str
    branch: str
    commit_sha: str
    findings: int
    patches: int
    error_message: str | None = None
    finished_at: datetime | None = None


def _repo_or_404(db: Session, repository_id: str) -> Repository:
    repo = db.get(Repository, repository_id)
    if repo is None or not repo.gitlab_project_id:
        raise HTTPException(404, "Repository not found")
    return repo


def _gitlab_get(token: str, path: str) -> httpx.Response:
    return httpx.get(
        f"{settings.gitlab_url}/api/v4{path}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )


@router.get("/repositories/{repository_id}/health", response_model=HealthResponse)
def repository_health(
    repository_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    repo = _repo_or_404(db, repository_id)
    token = fresh_access_token(db, user)
    checks: list[HealthCheck] = []

    try:
        resp = _gitlab_get(token, f"/projects/{repo.gitlab_project_id}")
        checks.append(HealthCheck(
            key="gitlab", ok=resp.status_code == 200,
            detail=repo.name if resp.status_code == 200 else f"GitLab {resp.status_code}",
        ))
    except httpx.RequestError as exc:
        checks.append(HealthCheck(key="gitlab", ok=False, detail=str(exc)[:200]))

    expected = f"{settings.webhook_base_url.rstrip('/')}/api/v1/webhooks/gitlab"
    try:
        resp = _gitlab_get(token, f"/projects/{repo.gitlab_project_id}/hooks")
        if resp.status_code == 200:
            hook = next((h for h in resp.json() if h.get("url") == expected), None)
            ok = bool(hook and hook.get("merge_requests_events"))
            checks.append(HealthCheck(key="webhook", ok=ok, detail=expected if ok else "missing"))
        else:
            checks.append(HealthCheck(key="webhook", ok=False, detail=f"GitLab {resp.status_code}"))
    except httpx.RequestError as exc:
        checks.append(HealthCheck(key="webhook", ok=False, detail=str(exc)[:200]))

    try:
        replies = celery_app.control.ping(timeout=1.5) or []
        checks.append(HealthCheck(key="worker", ok=bool(replies), detail=str(len(replies))))
    except Exception as exc:
        checks.append(HealthCheck(key="worker", ok=False, detail=str(exc)[:200]))

    try:
        t0 = time.monotonic()
        resp = httpx.get(f"{settings.ollama_url}/api/tags", timeout=5)
        elapsed = int((time.monotonic() - t0) * 1000)
        models = {m.get("name") for m in resp.json().get("models", [])} if resp.status_code == 200 else set()
        ok = settings.llm_model in models
        checks.append(HealthCheck(
            key="llm", ok=ok,
            detail=f"{settings.llm_model} · {elapsed} ms" if ok else settings.llm_model,
        ))
    except (httpx.RequestError, ValueError) as exc:
        checks.append(HealthCheck(key="llm", ok=False, detail=str(exc)[:200]))

    # The API and the worker run from the same image, so the engines found
    # here are the ones the scan task will call.
    engines = ["semgrep", "trivy", "gitleaks"]
    missing = [e for e in engines if shutil.which(e) is None]
    checks.append(HealthCheck(
        key="engines", ok=not missing,
        detail=" · ".join(engines) if not missing else ", ".join(missing),
    ))

    return HealthResponse(checks=checks)


@router.post("/repositories/{repository_id}/initial-scan", response_model=InitialScanResponse, status_code=202)
def initial_scan(
    repository_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    repo = _repo_or_404(db, repository_id)
    token = fresh_access_token(db, user)
    try:
        project = _gitlab_get(token, f"/projects/{repo.gitlab_project_id}")
        if project.status_code != 200:
            raise HTTPException(502, f"GitLab returned {project.status_code}")
        branch = project.json().get("default_branch")
        if not branch:
            raise HTTPException(409, "The repository has no commits yet")
        ref = _gitlab_get(token, f"/projects/{repo.gitlab_project_id}/repository/branches/{branch}")
        if ref.status_code != 200:
            raise HTTPException(502, f"GitLab returned {ref.status_code}")
        commit_sha = ref.json()["commit"]["id"]
    except httpx.RequestError as exc:
        raise HTTPException(502, f"Could not reach GitLab: {exc}") from exc

    # One scan per commit (uq_scan_runs_repo_commit): if the default branch
    # was already scanned, the wizard just follows that run.
    existing = db.query(ScanRun).filter_by(repository_id=repo.id, commit_sha=commit_sha).first()
    if existing is not None:
        return InitialScanResponse(scan_run_id=existing.id, branch=branch, commit_sha=commit_sha)

    scan_run_id = _enqueue_scan(
        db, repo, commit_sha, branch, triggered_by="onboarding",
        received_at=datetime.now(timezone.utc),
    )
    if scan_run_id is None:
        existing = db.query(ScanRun).filter_by(repository_id=repo.id, commit_sha=commit_sha).one()
        scan_run_id = existing.id
    log.info("onboarding.initial_scan", repo_id=repo.id, scan_run_id=scan_run_id, branch=branch)
    return InitialScanResponse(scan_run_id=scan_run_id, branch=branch, commit_sha=commit_sha)


@router.get("/scans/{scan_run_id}/progress", response_model=ScanProgress)
def scan_progress(scan_run_id: str, db: Session = Depends(get_db)):
    sr = db.get(ScanRun, scan_run_id)
    if sr is None:
        raise HTTPException(404, "Scan run not found")
    findings = db.query(func.count(Finding.id)).filter(Finding.scan_run_id == sr.id).scalar() or 0
    patches = (
        db.query(func.count(Patch.id))
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(Finding.scan_run_id == sr.id)
        .scalar() or 0
    )
    return ScanProgress(
        status=sr.status.value,
        branch=sr.branch,
        commit_sha=sr.commit_sha,
        findings=findings,
        patches=patches,
        error_message=sr.error_message,
        finished_at=sr.finished_at,
    )
