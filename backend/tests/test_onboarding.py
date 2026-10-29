"""Setup wizard endpoints: health checks, first scan of the default branch,
and the progress the wizard polls."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch as mock_patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.auth import current_user
from app.core.config import settings
from app.core.database import get_db
from app.main import app
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.models.patch import Patch
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus
from app.models.user import User

SHA = "b" * 40


@pytest.fixture
def client(db):
    def _override_get_db():
        yield db

    def _override_current_user():
        u = db.query(User).first()
        if u is None:
            u = User(gitlab_user_id=1, username="ana", email="a@x", name="Ana", gitlab_access_token="t")
            db.add(u)
            db.commit()
        return u

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[current_user] = _override_current_user
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def repo(db):
    r = Repository(name="g/test", url="http://gitlab/g/test.git", gitlab_project_id=7, webhook_secret="s")
    db.add(r)
    db.commit()
    return r


def _resp(status: int, body) -> httpx.Response:
    return httpx.Response(status, json=body, request=httpx.Request("GET", "http://x"))


def _gitlab(url: str, **_):
    if url.endswith("/projects/7"):
        return _resp(200, {"default_branch": "main"})
    if url.endswith("/branches/main"):
        return _resp(200, {"commit": {"id": SHA}})
    if url.endswith("/projects/7/hooks"):
        return _resp(200, [{
            "url": f"{settings.webhook_base_url.rstrip('/')}/api/v1/webhooks/gitlab",
            "merge_requests_events": True,
        }])
    if url.endswith("/api/tags"):
        return _resp(200, {"models": [{"name": settings.llm_model}]})
    raise AssertionError(url)


def test_routes_require_a_session():
    anon = TestClient(app)
    assert anon.get("/api/v1/repositories/x/health").status_code == 401
    assert anon.post("/api/v1/repositories/x/initial-scan").status_code == 401
    assert anon.get("/api/v1/scans/x/progress").status_code == 401


def test_health_reports_every_hop(client, repo):
    with mock_patch("app.api.onboarding.httpx.get", side_effect=_gitlab), \
         mock_patch("app.api.onboarding.fresh_access_token", return_value="t"), \
         mock_patch("app.api.onboarding.celery_app.control.ping", return_value=[{"w1": {"ok": "pong"}}]), \
         mock_patch("app.api.onboarding.shutil.which", return_value="/usr/bin/x"):
        body = client.get(f"/api/v1/repositories/{repo.id}/health").json()

    assert [c["key"] for c in body["checks"]] == ["gitlab", "webhook", "worker", "llm", "engines"]
    assert all(c["ok"] for c in body["checks"]), body


def test_health_flags_missing_webhook_and_engine(client, repo):
    def gitlab(url, **kw):
        if url.endswith("/hooks"):
            return _resp(200, [])
        return _gitlab(url, **kw)

    with mock_patch("app.api.onboarding.httpx.get", side_effect=gitlab), \
         mock_patch("app.api.onboarding.fresh_access_token", return_value="t"), \
         mock_patch("app.api.onboarding.celery_app.control.ping", return_value=[]), \
         mock_patch("app.api.onboarding.shutil.which", side_effect=lambda e: None if e == "trivy" else "/x"):
        checks = {c["key"]: c for c in client.get(f"/api/v1/repositories/{repo.id}/health").json()["checks"]}

    assert not checks["webhook"]["ok"]
    assert not checks["worker"]["ok"]
    assert not checks["engines"]["ok"] and checks["engines"]["detail"] == "trivy"


def test_initial_scan_enqueues_the_default_branch_head(client, repo, db):
    task = MagicMock()
    with mock_patch("app.api.onboarding.httpx.get", side_effect=_gitlab), \
         mock_patch("app.api.onboarding.fresh_access_token", return_value="t"), \
         mock_patch("app.api.webhooks.scan_repository_task", task):
        resp = client.post(f"/api/v1/repositories/{repo.id}/initial-scan")

    assert resp.status_code == 202
    body = resp.json()
    assert body["branch"] == "main" and body["commit_sha"] == SHA
    sr = db.get(ScanRun, body["scan_run_id"])
    assert sr.triggered_by == "onboarding" and sr.status == ScanRunStatus.queued
    assert task.delay.call_args.kwargs["mr_context"] is None


def test_initial_scan_follows_an_existing_run_for_the_same_commit(client, repo, db):
    sr = ScanRun(repository_id=repo.id, commit_sha=SHA, branch="main", status=ScanRunStatus.completed)
    db.add(sr)
    db.commit()
    task = MagicMock()
    with mock_patch("app.api.onboarding.httpx.get", side_effect=_gitlab), \
         mock_patch("app.api.onboarding.fresh_access_token", return_value="t"), \
         mock_patch("app.api.webhooks.scan_repository_task", task):
        body = client.post(f"/api/v1/repositories/{repo.id}/initial-scan").json()

    assert body["scan_run_id"] == sr.id
    task.delay.assert_not_called()


def test_progress_counts_findings_and_patches(client, repo, db):
    sr = ScanRun(
        repository_id=repo.id, commit_sha=SHA, branch="main", status=ScanRunStatus.running,
        started_at=datetime.now(timezone.utc),
    )
    db.add(sr)
    db.flush()
    for i in range(3):
        f = Finding(
            repository_id=repo.id, scan_run_id=sr.id, engine=FindingEngine.semgrep,
            rule_id=f"r{i}", severity=FindingSeverity.high, file_path="a.py",
            start_line=i + 1, end_line=i + 1, message="m", raw_output={},
        )
        db.add(f)
        db.flush()
        if i == 0:
            db.add(Patch(finding_id=f.id, can_fix=True, cwe="CWE-78"))
    db.commit()

    body = client.get(f"/api/v1/scans/{sr.id}/progress").json()

    assert body["status"] == "running"
    assert body["findings"] == 3 and body["patches"] == 1
