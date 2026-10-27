"""RF-VAL-02 publish_draft path: Draft title, low-confidence label, Spanish notice,
and discarded patches listed in the originating MR's summary comment."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.decision import WEAK_CONFIDENCE, WEAK_TESTS
from app.worker.tasks import (
    DRAFT_LABEL,
    _format_mr_comment,
    _publish_individual_patch,
    _publish_sca_batch,
)


class RecordingGitLab:
    def __init__(self):
        self.mr: dict = {}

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
