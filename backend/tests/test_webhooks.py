"""Tests for the GitLab webhook receiver (RF-WHK-01, RF-WHK-02)."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api.webhooks import _verify_token
from app.core.database import get_db
from app.main import app
from app.models.repository import Repository


@pytest.fixture
def client(db):
    """FastAPI TestClient that uses the SQLite test DB session instead of the live one."""

    def _override_get_db():
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def registered_repo(db):
    repo = Repository(
        name="test",
        url="https://gitlab.example.com/org/test",
        gitlab_project_id=42,
        webhook_secret="supersecret",
    )
    db.add(repo)
    db.commit()
    return repo


# ── _verify_token ────────────────────────────────────────────────────────────


def test_verify_token_accepts_matching_tokens():
    assert _verify_token("abc123", "abc123") is True


def test_verify_token_rejects_mismatch():
    assert _verify_token("abc123", "wrong") is False


def test_verify_token_rejects_missing():
    assert _verify_token(None, "abc") is False
    assert _verify_token("abc", None) is False
    assert _verify_token("", "") is False


# ── webhook endpoint ─────────────────────────────────────────────────────────


def test_webhook_rejects_unknown_project(client):
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "x", "X-Gitlab-Event": "Push Hook"},
        json={"project": {"id": 999}, "object_kind": "push"},
    )
    assert resp.status_code == 404


def test_webhook_rejects_bad_token(client, registered_repo):
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "wrong", "X-Gitlab-Event": "Push Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "push",
            "after": "a" * 40,
            "ref": "refs/heads/main",
        },
    )
    assert resp.status_code == 401


def test_webhook_rejects_missing_project(client):
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "x", "X-Gitlab-Event": "Push Hook"},
        json={"object_kind": "push"},
    )
    assert resp.status_code == 400


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_push_enqueues_scan(mock_task, client, registered_repo):
    mock_task.delay.return_value = MagicMock(id="task-123")
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Push Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "push",
            "after": "abc" + "0" * 37,
            "ref": "refs/heads/main",
        },
    )
    assert resp.status_code == 202
    assert resp.json()["status"] == "queued"
    mock_task.delay.assert_called_once()
    kwargs = mock_task.delay.call_args.kwargs
    assert kwargs["commit_sha"] == "abc" + "0" * 37
    assert kwargs["branch"] == "main"
    assert kwargs["triggered_by"] == "webhook_push"


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_mr_enqueues_scan_with_mr_context(mock_task, client, registered_repo):
    mock_task.delay.return_value = MagicMock(id="task-456")
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "merge_request",
            "object_attributes": {
                "action": "open",
                "iid": 7,
                "source_branch": "feature/x",
                "last_commit": {"id": "deadbeef" + "0" * 32},
            },
        },
    )
    assert resp.status_code == 202
    kwargs = mock_task.delay.call_args.kwargs
    assert kwargs["mr_context"] == {"gitlab_project_id": 42, "merge_request_iid": 7}
    assert kwargs["triggered_by"] == "webhook_merge_request"


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_ignores_already_scanned_commit(mock_task, client, registered_repo, db):
    from app.models.scan_run import ScanRun, ScanRunStatus
    sr = ScanRun(
        repository_id=registered_repo.id,
        commit_sha="abc" + "0" * 37,
        branch="main",
        status=ScanRunStatus.completed,
    )
    db.add(sr)
    db.commit()

    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Push Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "push",
            "after": "abc" + "0" * 37,
            "ref": "refs/heads/main",
        },
    )
    assert resp.status_code == 202
    mock_task.delay.assert_not_called()


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_ignores_mendra_authored_mr(mock_task, client, registered_repo):
    """Prevent feedback loop: MRs on branches we created ourselves must not re-trigger scans."""
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "merge_request",
            "object_attributes": {
                "action": "open",
                "iid": 99,
                "source_branch": "mendra/fix-abc12345",
                "last_commit": {"id": "f" * 40},
            },
        },
    )
    assert resp.status_code == 202
    mock_task.delay.assert_not_called()


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_ignores_unsupported_event(mock_task, client, registered_repo):
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Note Hook"},
        json={"project": {"id": 42}, "object_kind": "note"},
    )
    assert resp.status_code == 202  # endpoint default; ignored events still ack
    assert resp.json()["status"] == "ignored"
    mock_task.delay.assert_not_called()


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_push_passes_received_at_to_task(mock_task, client, registered_repo):
    """RF-MET: cycle time anchors at webhook arrival, not Celery pickup. The
    handler must capture the timestamp synchronously and pass it to the task."""
    import datetime as _dt
    mock_task.delay.return_value = MagicMock(id="task-ts")
    before = _dt.datetime.now(_dt.timezone.utc)
    client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Push Hook"},
        json={
            "project": {"id": 42}, "object_kind": "push",
            "after": "cafe" + "0" * 36, "ref": "refs/heads/develop",
        },
    )
    after = _dt.datetime.now(_dt.timezone.utc)
    kwargs = mock_task.delay.call_args.kwargs
    assert "received_at" in kwargs, "webhook must forward received_at to the task"
    received_at = _dt.datetime.fromisoformat(kwargs["received_at"])
    assert before <= received_at <= after, (
        "received_at must be captured during the request, not later in the task"
    )


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_mr_passes_received_at_to_task(mock_task, client, registered_repo):
    import datetime as _dt
    mock_task.delay.return_value = MagicMock(id="task-ts-mr")
    client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42}, "object_kind": "merge_request",
            "object_attributes": {
                "action": "open", "iid": 99,
                "source_branch": "feature/ts",
                "last_commit": {"id": "feed" + "0" * 36},
            },
        },
    )
    kwargs = mock_task.delay.call_args.kwargs
    assert "received_at" in kwargs
    _dt.datetime.fromisoformat(kwargs["received_at"])  # must parse as ISO-8601
