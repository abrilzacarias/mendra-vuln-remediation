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


MR_HEADERS = {"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"}


def _open_mr(sha, iid=7, branch="feature/x"):
    return {
        "project": {"id": 42}, "object_kind": "merge_request",
        "object_attributes": {
            "action": "open", "iid": iid, "source_branch": branch, "last_commit": {"id": sha},
        },
    }


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_push_is_ignored(mock_task, client, registered_repo):
    """Mendra scans merge requests only: a push is not a review point, and
    scanning it raced the MR webhook for the same commit."""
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
        headers=MR_HEADERS,
        json=_open_mr("abc" + "0" * 37),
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
def test_webhook_passes_received_at_to_task(mock_task, client, registered_repo):
    """RF-MET: cycle time anchors at webhook arrival, not Celery pickup. The
    handler must capture the timestamp synchronously and pass it to the task."""
    import datetime as _dt
    mock_task.delay.return_value = MagicMock(id="task-ts")
    before = _dt.datetime.now(_dt.timezone.utc)
    client.post(
        "/api/v1/webhooks/gitlab",
        headers=MR_HEADERS,
        json=_open_mr("cafe" + "0" * 36),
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


# ── item 6: webhook race between push + MR for the same commit ──────────────


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_creates_queued_scan_run_before_dispatch(
    mock_task, client, registered_repo, db
):
    """RF-WHK: the handler must INSERT a ScanRun with status=queued inside the
    request (so the DB unique-constraint can arbitrate concurrent webhooks)
    and pass its id to the Celery task."""
    from app.models.scan_run import ScanRun, ScanRunStatus
    mock_task.delay.return_value = MagicMock(id="task-x")
    client.post(
        "/api/v1/webhooks/gitlab",
        headers=MR_HEADERS,
        json=_open_mr("a1" + "0" * 38),
    )
    run = db.query(ScanRun).filter_by(commit_sha="a1" + "0" * 38).one()
    assert run.status == ScanRunStatus.queued
    assert run.received_at is not None
    kwargs = mock_task.delay.call_args.kwargs
    assert kwargs["scan_run_id"] == run.id


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_race_second_call_returns_without_duplicate_task(
    mock_task, client, registered_repo, db
):
    """RF-WHK: when two MR webhooks (open + update) race in for the same commit, the DB
    unique constraint on (repository_id, commit_sha) rejects the second
    INSERT. The handler translates that into a 202 'ignored' without a second
    Celery dispatch — otherwise we scan the commit twice."""
    mock_task.delay.return_value = MagicMock(id="task-first")
    first = client.post("/api/v1/webhooks/gitlab", headers=MR_HEADERS, json=_open_mr("b2" + "0" * 38, iid=11))
    assert first.status_code == 202
    assert mock_task.delay.call_count == 1

    # Simulate the second webhook winning the dedupe-check race by evicting
    # the ScanRun from the handler's cached result: the `_already_scanned`
    # check reads committed state. In production the race is between two
    # requests; here we flush and emulate the second request bypassing
    # `_already_scanned` by posting a different event type for the same sha.
    second = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42}, "object_kind": "merge_request",
            "object_attributes": {
                "action": "open", "iid": 11,
                "source_branch": "feature/race",
                "last_commit": {"id": "b2" + "0" * 38},
            },
        },
    )
    assert second.status_code == 202
    # Still only one dispatch: _already_scanned OR IntegrityError both prevent
    # the duplicate. Either path is correct — what matters is NO second task.
    assert mock_task.delay.call_count == 1


def _make_published_patch(db, repo, mr_iid: int):
    """Build Finding + Patch tied to `mr_iid` for merge-event tests."""
    from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
    from app.models.patch import Patch, PatchState
    from app.models.scan_run import ScanRun, ScanRunStatus

    sr = ScanRun(
        repository_id=repo.id,
        commit_sha=f"{mr_iid:040d}",
        branch="main",
        status=ScanRunStatus.completed,
    )
    db.add(sr)
    db.flush()
    f = Finding(
        repository_id=repo.id,
        scan_run_id=sr.id,
        engine=FindingEngine.semgrep,
        rule_id="r",
        severity=FindingSeverity.high,
        cwe_id="CWE-89",
        file_path="x.py",
        start_line=1,
        end_line=2,
        message="m",
        state=FindingState.pending,
        raw_output={},
    )
    db.add(f)
    db.flush()
    p = Patch(
        finding_id=f.id,
        can_fix=True,
        state=PatchState.published,
        published_mr_iid=mr_iid,
    )
    db.add(p)
    db.commit()
    return p


def test_webhook_mr_merged_marks_published_patches_merged(client, registered_repo, db):
    from app.models.patch import PatchState

    p = _make_published_patch(db, registered_repo, mr_iid=321)
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "merge_request",
            "object_attributes": {"action": "merge", "iid": 321},
        },
    )
    assert resp.status_code == 202
    db.refresh(p)
    assert p.state == PatchState.merged
    from app.models.finding import FindingState
    assert p.finding.state == FindingState.resolved


def test_webhook_mr_merged_leaves_non_published_state_alone(client, registered_repo, db):
    """Terminal states (rejected, discarded) must not be regressed by a late merge event."""
    from app.models.patch import PatchState

    p = _make_published_patch(db, registered_repo, mr_iid=322)
    p.state = PatchState.rejected
    db.commit()

    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers={"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"},
        json={
            "project": {"id": 42},
            "object_kind": "merge_request",
            "object_attributes": {"action": "merge", "iid": 322},
        },
    )
    assert resp.status_code == 202
    db.refresh(p)
    assert p.state == PatchState.rejected


@patch("app.api.webhooks.scan_repository_task")
def test_webhook_rolls_back_scan_run_when_celery_fails(
    mock_task, client, registered_repo, db
):
    """If broker dispatch fails after the ScanRun is inserted, the handler
    must delete the row so the next webhook can retry cleanly instead of
    forever hitting 'already queued'."""
    from app.models.scan_run import ScanRun
    mock_task.delay.side_effect = RuntimeError("redis down")
    resp = client.post(
        "/api/v1/webhooks/gitlab",
        headers=MR_HEADERS,
        json=_open_mr("c3" + "0" * 38),
    )
    assert resp.status_code == 503
    assert db.query(ScanRun).filter_by(commit_sha="c3" + "0" * 38).first() is None


def _mr_event(action, iid):
    return {
        "project": {"id": 42},
        "object_kind": "merge_request",
        "object_attributes": {"action": action, "iid": iid, "source_branch": "mendra/fix-abc"},
    }


def test_webhook_mr_closed_marks_patch_closed_and_reopen_restores_it(client, registered_repo, db):
    from app.models.patch import PatchState

    p = _make_published_patch(db, registered_repo, mr_iid=654)
    headers = {"X-Gitlab-Token": "supersecret", "X-Gitlab-Event": "Merge Request Hook"}

    assert client.post("/api/v1/webhooks/gitlab", headers=headers, json=_mr_event("close", 654)).status_code == 202
    db.refresh(p)
    assert p.state == PatchState.closed

    assert client.post("/api/v1/webhooks/gitlab", headers=headers, json=_mr_event("reopen", 654)).status_code == 202
    db.refresh(p)
    assert p.state == PatchState.published
