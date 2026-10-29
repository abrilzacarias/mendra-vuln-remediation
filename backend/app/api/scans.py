from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.core.database import get_db
from app.models.repository import Repository
from app.models.scan_run import ScanRun
from app.schemas.scan import (
    FindingResponse,
    RepositoryCreate,
    RepositoryResponse,
    ScanRequest,
    ScanRunResponse,
)
from app.worker.tasks import scan_repository_task

# Manual scan and repository endpoints expose findings and trigger work; same
# session requirement as the rest of the dashboard API.
router = APIRouter(prefix="/api/v1", tags=["scans"], dependencies=[Depends(current_user)])


@router.post("/repositories", response_model=RepositoryResponse, status_code=201)
def create_repository(body: RepositoryCreate, db: Session = Depends(get_db)):
    existing = db.query(Repository).filter_by(url=body.url).first()
    if existing:
        return existing
    repo = Repository(name=body.name, url=body.url, gitlab_project_id=body.gitlab_project_id)
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return repo


@router.post("/scans", status_code=202)
def trigger_scan(body: ScanRequest, db: Session = Depends(get_db)):
    repo = db.get(Repository, body.repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    task = scan_repository_task.delay(
        repository_id=body.repository_id,
        repo_url=body.repo_url,
        commit_sha=body.commit_sha,
        branch=body.branch,
    )
    return {"task_id": task.id, "status": "queued"}


@router.get("/scans/{scan_run_id}", response_model=ScanRunResponse)
def get_scan(scan_run_id: str, db: Session = Depends(get_db)):
    sr = db.get(ScanRun, scan_run_id)
    if not sr:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return sr


@router.get("/scans/{scan_run_id}/findings", response_model=list[FindingResponse])
def get_findings(scan_run_id: str, db: Session = Depends(get_db)):
    sr = db.get(ScanRun, scan_run_id)
    if not sr:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return sr.findings
