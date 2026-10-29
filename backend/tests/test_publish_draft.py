"""RF-VAL-02 publish_draft path: Draft title, low-confidence label, Spanish notice,
and discarded patches listed in the originating MR's summary comment."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.decision import WEAK_CONFIDENCE, WEAK_TESTS
from app.worker.tasks import (
    DRAFT_LABEL,
    OVERRIDE_LABEL,
    _format_mr_comment,
    _publish_individual_patch,
    _publish_sca_batch,
)


class RecordingGitLab:
    def __init__(self):
        self.mr: dict = {}
        self.deleted: list[str] = []

    def has_open_mr_from(self, project_id, branch):
        return False

    def delete_branch(self, project_id, branch):
        self.deleted.append(branch)

    def create_commit_on_new_branch(self, **_):
        return {}

    def open_merge_request(self, **kwargs):
        self.mr = kwargs
        return {"iid": 7}


def _candidate(**overrides):
    c = {
        "patch_id": "abcdef1234", "file_path": "app.py", "fixed_code": "x = 2\n",
        "change_summary": "fix it", "explanation": "because", "unit_start": 1, "unit_end": 1,
        "cwe": "CWE-89", "rule_id": "r", "pkg_name": "", "installed_version": "", "fixed_version": "",
    }
    c.update(overrides)
    return c


def test_publish_opens_normal_mr_without_label(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    _publish_individual_patch(gl, 1, "main", _candidate(), str(tmp_path))
    assert not gl.mr["title"].startswith("Draft:")
    assert not gl.mr["labels"]
    assert "Borrador" not in gl.mr["description"]


def test_draft_low_confidence_has_prefix_label_and_notice(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    c = _candidate(draft=True, weak_signal=WEAK_CONFIDENCE, confidence=0.62)
    _publish_individual_patch(gl, 1, "main", c, str(tmp_path))
    assert gl.mr["title"].startswith("Draft: [Mendra]")
    assert gl.mr["labels"] == [DRAFT_LABEL]
    assert gl.mr["description"].startswith("> **Borrador por baja confianza.**")
    assert "0.62" in gl.mr["description"]
    assert "umbral" in gl.mr["description"]


def test_draft_failing_test_names_the_test_as_weak_signal(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    c = _candidate(draft=True, weak_signal=WEAK_TESTS, confidence=0.9)
    _publish_individual_patch(gl, 1, "main", c, str(tmp_path))
    assert "el test asociado falla" in gl.mr["description"]


def test_sca_batch_draft(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    gl = RecordingGitLab()
    c = _candidate(file_path="requirements.txt", fixed_code="requests==2.20.0\n", pkg_name="requests",
                   draft=True, weak_signal=WEAK_CONFIDENCE, confidence=0.6)
    _publish_sca_batch(gl, 1, "main", "requirements.txt", [c], str(tmp_path))
    assert gl.mr["title"].startswith("Draft: ")
    assert gl.mr["labels"] == [DRAFT_LABEL]
    assert gl.mr["description"].startswith("> **Borrador")


def test_mr_comment_lists_discards_with_reason():
    f = Finding(engine=FindingEngine.semgrep, rule_id="r1", severity=FindingSeverity.high,
                message="m", file_path="a.py", start_line=3, end_line=4, raw_output={})
    text = _format_mr_comment([f], [(f, "GATE-02 fail: diff touches lines outside scope")])
    assert "Descartados — sin MR (1)" in text
    assert "a.py:3: GATE-02 fail" in text


def test_mr_comment_without_discards_has_no_section():
    assert "Descartados" not in _format_mr_comment([], [])


def test_override_draft_carries_discard_reason_reviewer_and_own_label(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    c = _candidate(
        draft=True, confidence=0.4,
        override_reason="VAL-01: patched unit does not compile", actor_username="root",
    )
    _publish_individual_patch(gl, 1, "main", c, str(tmp_path))
    assert gl.mr["title"].startswith("Draft: [Mendra]")
    assert gl.mr["labels"] == [OVERRIDE_LABEL]
    assert gl.mr["description"].startswith("> **Abierto pese al descarte.**")
    assert "does not compile" in gl.mr["description"]
    assert "`root`" in gl.mr["description"]


def test_push_scan_without_mr_hands_approved_patches_to_review(db):
    """A push-triggered scan has no MR to publish against; its approved patches
    must land in needs_review, not stay in `validated` ("publishing") forever."""
    from contextlib import contextmanager
    from datetime import datetime, timezone
    from unittest.mock import patch

    from app.models.finding import FindingState
    from app.models.patch import Patch, PatchState
    from app.models.repository import Repository
    from app.models.scan_run import ScanRun, ScanRunStatus
    from app.worker.tasks import _publish_patches_as_prs

    repo = Repository(name="t/r", url="http://gitlab/t/r.git", gitlab_project_id=1)
    db.add(repo)
    db.flush()
    sr = ScanRun(repository_id=repo.id, commit_sha="a" * 40, branch="feature",
                 status=ScanRunStatus.completed, started_at=datetime.now(timezone.utc))
    db.add(sr)
    db.flush()
    f = Finding(repository_id=repo.id, scan_run_id=sr.id, engine=FindingEngine.gitleaks,
                rule_id="stripe-access-token", severity=FindingSeverity.high, file_path="cfg.py",
                start_line=2, end_line=2, message="secret", state=FindingState.pending, raw_output={})
    db.add(f)
    db.flush()
    p = Patch(finding_id=f.id, can_fix=True, fixed_code="x", state=PatchState.validated)
    db.add(p)
    db.commit()

    @contextmanager
    def _session():
        yield db
        db.commit()

    with patch("app.worker.tasks.get_session", side_effect=_session):
        counts = _publish_patches_as_prs(sr.id, repo.id, sr.commit_sha, None, "/nonexistent")

    assert counts["skipped"] == 1
    db.refresh(p)
    assert p.state == PatchState.needs_review


def _http_error(status):
    import httpx

    request = httpx.Request("POST", "http://gitlab/api/v4/projects/1/merge_requests")
    return httpx.HTTPStatusError("gitlab", request=request, response=httpx.Response(status, request=request))


def test_publish_clears_an_orphan_branch_left_by_a_failed_attempt(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    _publish_individual_patch(gl, 1, "main", _candidate(), str(tmp_path))
    assert gl.deleted == ["mendra/fix-abcdef12"]


def test_publish_retries_a_rejected_mr_open_once(tmp_path, monkeypatch):
    monkeypatch.setattr("app.worker.tasks.time.sleep", lambda _: None)
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()
    calls = []

    def flaky_open(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise _http_error(400)
        return {"iid": 9}

    gl.open_merge_request = flaky_open
    assert _publish_individual_patch(gl, 1, "main", _candidate(), str(tmp_path)) == 9
    assert len(calls) == 2


def test_publish_removes_its_branch_when_the_mr_cannot_be_opened(tmp_path, monkeypatch):
    import pytest

    monkeypatch.setattr("app.worker.tasks.time.sleep", lambda _: None)
    (tmp_path / "app.py").write_text("x = 1\n")
    gl = RecordingGitLab()

    def always_rejected(**_):
        raise _http_error(400)

    gl.open_merge_request = always_rejected
    with pytest.raises(Exception):
        _publish_individual_patch(gl, 1, "main", _candidate(), str(tmp_path))
    # Once before creating (orphan sweep) and once after the failure (cleanup).
    assert gl.deleted == ["mendra/fix-abcdef12", "mendra/fix-abcdef12"]
