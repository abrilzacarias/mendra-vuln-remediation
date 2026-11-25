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


@pytest.fixture(autouse=True)
def _grant_gitlab_access():
    # The mutation endpoints now gate on the reviewer's GitLab access level
    # (see docs/access-control.md); stub the lookup so it doesn't hit GitLab.
    with mock_patch("app.core.gitlab_access.gitlab_access_level", return_value=50):
        yield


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


# ── /patches/{id}/merge ─────────────────────────────────────────────────────


@pytest.fixture
def published_patch(needs_review_patch, db):
    needs_review_patch.state = PatchState.published
    needs_review_patch.published_mr_iid = 5
    db.commit()
    return needs_review_patch


def _open_mr(**overrides):
    return {"iid": 5, "state": "opened", "sha": "b" * 40, "draft": False, "title": "fix sqli", **overrides}


def _gitlab_status_error(status, message="nope"):
    import httpx

    request = httpx.Request("PUT", "http://gitlab/api/v4/projects/1/merge_requests/5/merge")
    response = httpx.Response(status, json={"message": message}, request=request)
    return httpx.HTTPStatusError("gitlab", request=request, response=response)


def test_merge_endpoint_rejects_patch_without_open_mr(client, needs_review_patch):
    r = client.post(f"/api/v1/patches/{needs_review_patch.id}/merge")
    assert r.status_code == 409


def test_merge_endpoint_merges_with_reviewer_token_and_marks_merged(client, published_patch, db):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr()
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge")

    assert r.status_code == 200
    assert Client.call_args.kwargs["oauth_token"] == "t"
    gl.merge_merge_request.assert_called_once_with(1, 5, sha="b" * 40)
    db.refresh(published_patch)
    assert published_patch.state == PatchState.merged
    assert published_patch.finding.state == FindingState.resolved


def test_merge_endpoint_refuses_draft_without_explicit_removal(client, published_patch, db):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr(draft=True, title="Draft: fix sqli")
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge")

    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "draft"
    gl.merge_merge_request.assert_not_called()
    db.refresh(published_patch)
    assert published_patch.state == PatchState.published


def test_merge_endpoint_removes_draft_when_asked(client, published_patch):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr(draft=True, title="Draft: fix sqli")
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge", json={"remove_draft": True})

    assert r.status_code == 200
    gl.update_merge_request.assert_called_once_with(1, 5, title="fix sqli")
    gl.merge_merge_request.assert_called_once()


def test_merge_endpoint_maps_unmergeable_to_409_and_keeps_state(client, published_patch, db):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr()
        gl.merge_merge_request.side_effect = _gitlab_status_error(405, "Branch cannot be merged")
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge")

    assert r.status_code == 409
    assert "Branch cannot be merged" in r.json()["detail"]
    db.refresh(published_patch)
    assert published_patch.state == PatchState.published


def test_merge_endpoint_maps_expired_token_to_401(client, published_patch):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        Client.return_value.get_merge_request.side_effect = _gitlab_status_error(401)
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge")

    assert r.status_code == 401


def test_merge_endpoint_reconciles_mr_already_merged_in_gitlab(client, published_patch, db):
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr(state="merged")
        r = client.post(f"/api/v1/patches/{published_patch.id}/merge")

    assert r.status_code == 200
    gl.merge_merge_request.assert_not_called()
    db.refresh(published_patch)
    assert published_patch.state == PatchState.merged


def test_merge_endpoint_clears_draft_mirror_when_removing_draft(client, published_patch, db):
    published_patch.mr_draft = True
    db.commit()
    with mock_patch("app.api.patches.GitLabClient") as Client:
        Client.return_value.get_merge_request.return_value = _open_mr(draft=True, title="Draft: fix sqli")
        client.post(f"/api/v1/patches/{published_patch.id}/merge", json={"remove_draft": True})

    db.refresh(published_patch)
    assert published_patch.mr_draft is False


# ── /patches/{id}/ready ─────────────────────────────────────────────────────


def test_ready_endpoint_undrafts_without_merging(client, published_patch, db):
    published_patch.mr_draft = True
    db.commit()
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr(draft=True, title="Draft: [Mendra] fix sqli")
        r = client.post(f"/api/v1/patches/{published_patch.id}/ready")

    assert r.status_code == 200
    assert Client.call_args.kwargs["oauth_token"] == "t"
    gl.update_merge_request.assert_called_once_with(1, 5, title="[Mendra] fix sqli")
    gl.merge_merge_request.assert_not_called()
    db.refresh(published_patch)
    assert published_patch.mr_draft is False
    assert published_patch.state == PatchState.published


def test_ready_endpoint_syncs_mirror_when_already_undrafted_in_gitlab(client, published_patch, db):
    published_patch.mr_draft = True
    db.commit()
    with mock_patch("app.api.patches.GitLabClient") as Client:
        gl = Client.return_value
        gl.get_merge_request.return_value = _open_mr()
        r = client.post(f"/api/v1/patches/{published_patch.id}/ready")

    assert r.status_code == 200
    gl.update_merge_request.assert_not_called()
    db.refresh(published_patch)
    assert published_patch.mr_draft is False


# ── /patches/{id}/publish on a discarded patch ("open it anyway") ───────────


def test_publish_endpoint_overrides_rejected_patch_as_draft(client, needs_review_patch, db):
    from app.core.telemetry import log_event

    needs_review_patch.state = PatchState.rejected
    log_event(db, "patch", needs_review_patch.id, "decision_resolved", {
        "decision": "discard", "reasons": ["VAL-01: patched unit does not compile"],
    })
    db.commit()
    with mock_patch("app.worker.tasks.publish_single_patch_task") as mock_task:
        resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")

    assert resp.status_code == 202
    kwargs = mock_task.delay.call_args.kwargs
    assert kwargs["draft"] is True
    assert kwargs["restore_state"] == "rejected"
    assert "does not compile" in kwargs["override_reason"]
    db.refresh(needs_review_patch)
    assert needs_review_patch.state == PatchState.validated


def test_publish_endpoint_refuses_override_without_code(client, needs_review_patch, db):
    needs_review_patch.state = PatchState.discarded
    needs_review_patch.can_fix = False
    needs_review_patch.fixed_code = ""
    db.commit()
    with mock_patch("app.worker.tasks.publish_single_patch_task") as mock_task:
        resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")

    assert resp.status_code == 409
    mock_task.delay.assert_not_called()


def test_publish_override_rolls_back_to_discarded_state_when_broker_fails(client, needs_review_patch, db):
    needs_review_patch.state = PatchState.rejected
    db.commit()
    with mock_patch("app.worker.tasks.publish_single_patch_task") as mock_task:
        mock_task.delay.side_effect = RuntimeError("redis down")
        resp = client.post(f"/api/v1/patches/{needs_review_patch.id}/publish")

    assert resp.status_code == 503
    db.refresh(needs_review_patch)
    assert needs_review_patch.state == PatchState.rejected


# ── /findings/{id}/false-positive ───────────────────────────────────────────


def test_false_positive_marks_every_finding_with_the_fingerprint(client, needs_review_patch, db):
    from app.models.finding import FindingState

    f = needs_review_patch.finding
    f.fingerprint = "fp-x"
    sibling = Finding(
        repository_id=f.repository_id, scan_run_id=f.scan_run_id, engine=f.engine,
        rule_id=f.rule_id, severity=f.severity, file_path=f.file_path, start_line=f.start_line,
        end_line=f.end_line, message=f.message, state=FindingState.pending, raw_output={},
        fingerprint="fp-x",
    )
    db.add(sibling)
    db.commit()

    r = client.post(f"/api/v1/findings/{f.id}/false-positive", json={"reason": "test fixture"})

    assert r.status_code == 200
    db.refresh(f)
    db.refresh(sibling)
    assert f.state == FindingState.false_positive
    assert sibling.state == FindingState.false_positive
    assert client.get(f"/api/v1/findings/{f.id}").json()["false_positive"] is True


def test_false_positive_can_be_undone(client, needs_review_patch, db):
    from app.models.finding import FindingState

    f = needs_review_patch.finding
    client.post(f"/api/v1/findings/{f.id}/false-positive")
    r = client.delete(f"/api/v1/findings/{f.id}/false-positive")

    assert r.status_code == 200
    db.refresh(f)
    # It has a patch, so it goes back to the review queue rather than `pending`.
    assert f.state == FindingState.referred_to_review


def test_false_positive_refused_while_mr_is_open(client, published_patch):
    r = client.post(f"/api/v1/findings/{published_patch.finding.id}/false-positive")
    assert r.status_code == 409


def test_false_positive_view_lists_only_ruled_out_findings(client, needs_review_patch):
    f = needs_review_patch.finding
    assert client.get("/api/v1/findings?false_positives=true").json()["total"] == 0
    client.post(f"/api/v1/findings/{f.id}/false-positive")

    ids = [i["id"] for i in client.get("/api/v1/findings?false_positives=true").json()["items"]]
    assert ids == [f.id]
    assert f.id not in [i["id"] for i in client.get("/api/v1/findings").json()["items"]]
