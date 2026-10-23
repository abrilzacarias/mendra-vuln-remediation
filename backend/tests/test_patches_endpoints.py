"""RF-VAL-02 human-review endpoints: POST /patches/{id}/publish and /discard."""

from datetime import datetime, timezone
from unittest.mock import patch as mock_patch

import pytest
from fastapi.testclient import TestClient

from app.api.auth import current_user
from app.core.database import get_db
from app.main import app
from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus
from app.models.user import User


@pytest.fixture
def client(db):
    def _override_get_db():
        yield db

    def _override_current_user():
        existing = db.query(User).first()
        if existing:
            return existing
        u = User(
            gitlab_user_id=1,
            username="reviewer",
            email="reviewer@example.com",
            name="Reviewer",
            gitlab_access_token="t",
        )
        db.add(u)
        db.commit()
        return u

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[current_user] = _override_current_user
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def needs_review_patch(db):
    repo = Repository(
        name="t/r", url="https://gitlab.example.com/t/r", gitlab_project_id=1,
    )
    db.add(repo)
    db.flush()
    sr = ScanRun(
        repository_id=repo.id,
        commit_sha="a" * 40,
        branch="main",
        status=ScanRunStatus.completed,
        started_at=datetime.now(timezone.utc),
    )
    db.add(sr)
    db.flush()
    f = Finding(
        repository_id=repo.id,
        scan_run_id=sr.id,
        engine=FindingEngine.semgrep,
        rule_id="python.lang.sqli",
        severity=FindingSeverity.high,
        cwe_id="CWE-89",
        file_path="app.py",
        start_line=10,
        end_line=20,
        message="SQL injection",
        state=FindingState.pending,
        raw_output={},
    )
    db.add(f)
    db.flush()
    p = Patch(
        finding_id=f.id,
        can_fix=True,
        cwe="CWE-89",
        explanation="use parameterized query",
        fixed_code="def q(x): return db.execute('select ? ', (x,))",
        change_summary="parameterize",
        confidence=0.7,  # below auto-publish → human_review
        state=PatchState.needs_review,
        val01_compiles=True,
        val01_tests_pass=True,
        gate02_rule_cleared=True,
        gate02_diff_in_scope=True,
    )
    db.add(p)
    db.commit()
    return p


# ── /patches/{id}/publish ───────────────────────────────────────────────────


def test_publish_endpoint_rejects_non_needs_review_patch(client, needs_review_patch, db):
    needs_review_patch.state = PatchState.proposed
    db.commit()
    resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")
    assert resp.status_code == 409
    assert "needs_review" in resp.json()["detail"]


def test_publish_endpoint_flips_state_and_enqueues_task(client, needs_review_patch, db):
    with mock_patch("app.worker.tasks.publish_single_patch_task") as mock_task:
        mock_task.delay.return_value = type("R", (), {"id": "t-1"})()
        resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")
    assert resp.status_code == 202
    assert resp.json()["status"] == "queued"
    db.refresh(needs_review_patch)
    # Flipped to validated inside the request so a double-click gets 409
    assert needs_review_patch.state == PatchState.validated
    mock_task.delay.assert_called_once()
    kwargs = mock_task.delay.call_args.kwargs
    assert kwargs["patch_id"] == needs_review_patch.id
    assert "actor_user_id" in kwargs


def test_publish_endpoint_rolls_back_when_broker_fails(client, needs_review_patch, db):
    with mock_patch("app.worker.tasks.publish_single_patch_task") as mock_task:
        mock_task.delay.side_effect = RuntimeError("redis down")
        resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")
    assert resp.status_code == 503
    db.refresh(needs_review_patch)
    # Rolled back so the reviewer can retry — the patch is NOT silently stuck in `validated`.
    assert needs_review_patch.state == PatchState.needs_review


def test_publish_endpoint_404_on_missing_patch(client):
    resp = client.post("/api/v1/patches/does-not-exist/publish")
    assert resp.status_code == 404


# ── /patches/{id}/discard ───────────────────────────────────────────────────


def test_discard_endpoint_sets_discarded_without_reason(client, needs_review_patch, db):
    resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/discard")
    assert resp.status_code == 200
    db.refresh(needs_review_patch)
    assert needs_review_patch.state == PatchState.discarded


def test_discard_endpoint_persists_reason_in_event_log(client, needs_review_patch, db):
    from app.models.event_log import EventLog
    resp = client.post(
        f"/api/v1/patches/{needs_review_patch.id}/discard",
        json={"reason": "the LLM misread the control-flow"},
    )
    assert resp.status_code == 200
    evt = (
        db.query(EventLog)
        .filter_by(entity_type="patch", entity_id=needs_review_patch.id,
                   event_type="patch_discarded_by_human")
        .one()
    )
    assert evt.payload["reason"] == "the LLM misread the control-flow"
    assert evt.payload["actor_username"] == "reviewer"


def test_discard_endpoint_rejects_non_needs_review_patch(client, needs_review_patch, db):
    needs_review_patch.state = PatchState.published
    db.commit()
    resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/discard")
    assert resp.status_code == 409
