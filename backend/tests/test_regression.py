"""Tests for RF-GATE-02 (post-patch regression gate)."""

from unittest.mock import patch as mock_patch

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.regression import _diff_in_scope, check_regression


def _f(file_path="app.py", start_line=5, end_line=5, engine="semgrep"):
    return Finding(
        engine=FindingEngine(engine),
        severity=FindingSeverity.high,
        rule_id="python.lang.r1", message="x",
        file_path=file_path, start_line=start_line, end_line=end_line,
        language="python", raw_output={},
    )


# ── _diff_in_scope ──────────────────────────────────────────────────────────


def test_diff_in_scope_when_only_target_lines_change():
    original = "a\nb\nc\nd\ne\n"
    patched = "a\nb\nc\nd\nE\n"  # only line 5 changed
    in_scope, oos = _diff_in_scope(original, patched, start_line=5, end_line=5)
    assert in_scope is True
    assert oos == []


def test_diff_out_of_scope_when_other_lines_change():
    original = "a\nb\nc\nd\ne\n"
    patched = "A\nb\nc\nd\nE\n"  # lines 1 AND 5 changed; scope is only line 5
    in_scope, oos = _diff_in_scope(original, patched, start_line=5, end_line=5)
    assert in_scope is False
    assert len(oos) == 1


def test_diff_in_scope_handles_insertions_at_boundary():
    original = "a\nb\n"
    patched = "a\nb_fixed\n"
    in_scope, _ = _diff_in_scope(original, patched, start_line=2, end_line=2)
    assert in_scope is True


# ── check_regression end-to-end (mocked engines) ────────────────────────────


def test_rule_cleared_when_semgrep_no_longer_fires(tmp_path):
    (tmp_path / "app.py").write_text("import os\nos.system(x)\n" + "\n" * 10)
    f = _f(start_line=2, end_line=2)
    with mock_patch("app.remediation.regression.semgrep_engine.run_semgrep") as mock_sem:
        mock_sem.return_value = []  # no findings on patched tree
        result = check_regression(f, "import subprocess\nsubprocess.run([x], shell=False)\n" + "\n" * 10,
                                   repo_root=tmp_path)
    assert result.rule_cleared is True
    assert result.diff_in_scope is True


def test_rule_not_cleared_when_semgrep_still_fires(tmp_path):
    (tmp_path / "app.py").write_text("os.system(x)\n")
    f = _f(start_line=1, end_line=1)
    with mock_patch("app.remediation.regression.semgrep_engine.run_semgrep") as mock_sem:
        mock_sem.return_value = [{"check_id": "python.lang.r1", "path": str(tmp_path / "app.py")}]
        result = check_regression(f, "os.system(y)\n", repo_root=tmp_path)
    assert result.rule_cleared is False


def test_missing_original_file_fails_gracefully(tmp_path):
    f = _f(file_path="nope.py")
    result = check_regression(f, "fixed\n", repo_root=tmp_path)
    assert result.rule_cleared is False
    assert result.diff_in_scope is False
    assert "missing" in (result.error or "").lower()
