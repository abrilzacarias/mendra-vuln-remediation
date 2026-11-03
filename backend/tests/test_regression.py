"""Tests for RF-GATE-02 (post-patch regression gate)."""

import shutil
import subprocess
from pathlib import Path

import pytest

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


# ── RF-GATE-02 scope exception for stdlib imports (item 10) ─────────────────


def test_stdlib_import_outside_unit_passes_gate02():
    """A fix for a module-level secret needs `import os` at the top of the
    file. The import insertion is strictly out of the finding's line range,
    but it's a whitelisted stdlib module → GATE-02 must accept."""
    original = (
        'import logging\n'
        '\n'
        'DB_PASSWORD = "abril123"\n'
    )
    patched = (
        'import logging\n'
        'import os\n'
        '\n'
        'DB_PASSWORD = os.getenv("DB_PASSWORD")\n'
    )
    in_scope, oos = _diff_in_scope(
        original, patched, start_line=3, end_line=3, language="python",
    )
    assert in_scope is True, f"got OOS={oos}"
    assert oos == []


def test_third_party_import_outside_unit_fails_gate02():
    """A `requests` import outside scope must still be rejected — the
    whitelist is deliberately stdlib-only."""
    original = (
        'import logging\n'
        '\n'
        'HASH = "ab12cd34"\n'
    )
    patched = (
        'import logging\n'
        'import requests\n'  # NOT stdlib
        '\n'
        'HASH = compute()\n'
    )
    in_scope, oos = _diff_in_scope(
        original, patched, start_line=3, end_line=3, language="python",
    )
    assert in_scope is False
    assert len(oos) == 1


def test_stdlib_import_from_statement_passes():
    """`from urllib.parse import quote` is a whitelisted stdlib import — the
    root (`urllib`) is in the whitelist."""
    original = 'URL = base + user_input\n'
    patched = (
        'from urllib.parse import quote\n'
        '\n'
        'URL = base + quote(user_input)\n'
    )
    in_scope, oos = _diff_in_scope(
        original, patched, start_line=1, end_line=1, language="python",
    )
    assert in_scope is True, f"got OOS={oos}"


def test_out_of_scope_code_change_still_rejected_even_near_stdlib_imports():
    """Mixed hunk: one stdlib import + one non-import line → whole hunk is
    not purely stdlib imports, so reject."""
    original = (
        'x = 1\n'
        '\n'
        'KEY = "secret"\n'
    )
    patched = (
        'import os\n'
        'x = 42\n'  # ← out-of-scope code change, not an import
        '\n'
        'KEY = os.getenv("KEY")\n'
    )
    in_scope, oos = _diff_in_scope(
        original, patched, start_line=3, end_line=3, language="python",
    )
    assert in_scope is False
    assert len(oos) >= 1


# ── ítem 18: perf — scoped rule re-run + hardlink tree ─────────────────────


def test_semgrep_cleared_passes_include_path_to_scope_the_scan(tmp_path, monkeypatch):
    """GATE-02 should call Semgrep with --include=<finding file> so a repo
    with 10k files becomes a 1-file scan per patch."""
    from app.remediation.regression import _semgrep_cleared, _materialize_patched_tree
    from app.engines import semgrep as semgrep_engine
    from app.models.finding import Finding, FindingEngine, FindingSeverity

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("def ok(): pass\n")
    (tmp_path / "other.py").write_text("print('untouched')\n")

    f = Finding(
        engine=FindingEngine.semgrep, severity=FindingSeverity.high,
        rule_id="python.lang.security.audit.formatted-sql",
        message="x", file_path="src/app.py", start_line=1, end_line=1,
        language="python", raw_output={},
    )
    captured = {}

    def _spy(repo_path, include_path=None):
        captured["path"] = str(repo_path)
        captured["include_path"] = include_path
        return []

    monkeypatch.setattr(semgrep_engine, "run_semgrep", _spy)
    _semgrep_cleared(f, tmp_path)

    assert captured["include_path"] == "src/app.py", (
        f"expected include_path='src/app.py', got {captured['include_path']!r} "
        "— without this the regression gate re-scans the full repo per patch"
    )


def test_materialize_patched_tree_isolates_the_patched_file(tmp_path):
    """Even on POSIX hardlinks, writing the patched file must NOT mutate the
    original. We rely on this invariant for correctness — a bug here would
    silently alter the clone the LLM already saw."""
    from app.remediation.regression import _materialize_patched_tree

    src = tmp_path / "orig"
    src.mkdir()
    (src / "app.py").write_text("ORIGINAL\n")
    (src / "unchanged.py").write_text("stays\n")

    dst = tmp_path / "patched"
    _materialize_patched_tree(src, dst, "app.py", "PATCHED\n")

    assert (dst / "app.py").read_text() == "PATCHED\n"
    assert (src / "app.py").read_text() == "ORIGINAL\n", \
        "materialize_patched_tree must not mutate the original repo"
    # The untouched file reflects the original (either via hardlink or copy)
    assert (dst / "unchanged.py").read_text() == "stays\n"


def test_unknown_language_does_not_grant_stdlib_exception():
    """For languages we don't have a whitelist for (Ruby, Go, …), the strict
    scope check applies — no exceptions."""
    original = (
        'x = 1\n'
        '\n'
        'KEY = "secret"\n'
    )
    patched = (
        'require "os"\n'  # Ruby syntax, inserted OUT of scope
        'x = 1\n'
        '\n'
        'KEY = ENV["KEY"]\n'
    )
    in_scope, oos = _diff_in_scope(
        original, patched, start_line=3, end_line=3, language="ruby",
    )
    assert in_scope is False
    assert len(oos) >= 1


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


# ── RF-GATE-02 × Gitleaks: must scan the working tree, NOT the git history ──
#
# Regression test for the "secrets never clear GATE-02" bug: the previous
# implementation re-ran `gitleaks detect` on a copy of the repo that included
# .git/, so a secret that lived only in commit history (because the working
# tree was already patched) kept firing. The fix is to pass --no-git in the
# regression gate: the gate is a check against the patched working tree, not
# the commit log.


@pytest.fixture
def gitleaks_repo_with_fixed_secret(tmp_path):
    """Repo whose head commit still contains a Stripe-shaped secret, with the
    file in the working tree patched to use an env var. The regression gate
    should treat this as 'rule cleared': the leaked literal is gone from the
    working copy."""
    if shutil.which("gitleaks") is None or shutil.which("git") is None:
        pytest.skip("gitleaks or git not installed")

    (tmp_path / "config.py").write_text(
        'STRIPE = "sk_live_51H8aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPqRsTuVw"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "introduce secret"], cwd=tmp_path, check=True)

    # The patched working tree — this is what GATE-02 should actually inspect.
    patched_source = (
        'import os\n'
        'STRIPE = os.environ.get("STRIPE_KEY")\n'
        'if not STRIPE:\n'
        '    raise RuntimeError("STRIPE_KEY required")\n'
    )
    return tmp_path, patched_source


def test_gate02_rule_cleared_for_secret_only_in_history(gitleaks_repo_with_fixed_secret):
    """Reproduces the bug: before the fix, `rule_cleared` is False because
    `gitleaks detect` without --no-git scans history and re-finds the secret.
    After the fix (scan the working tree only) it must be True."""
    tmp_path, patched_source = gitleaks_repo_with_fixed_secret
    f = Finding(
        engine=FindingEngine.gitleaks,
        severity=FindingSeverity.high,
        rule_id="stripe-access-token", message="Stripe token",
        file_path="config.py", start_line=1, end_line=1,
        language=None, raw_output={},
    )
    # unit_start/end=1 so apply_patch replaces the single secret line.
    result = check_regression(
        f, patched_source, repo_root=tmp_path,
        unit_start_line=1, unit_end_line=1,
    )
    assert result.rule_cleared is True, (
        "GATE-02 must only inspect the patched working tree. The secret still "
        "present in commit history is not a reason to discard the patch."
    )


# ── GATE-02 for SCA: only the patched manifest counts ───────────────────────


def test_trivy_cleared_ignores_the_same_advisory_in_another_manifest(tmp_path, monkeypatch):
    from app.engines import trivy as trivy_engine
    from app.models.finding import Finding, FindingEngine, FindingSeverity
    from app.remediation import regression

    finding = Finding(
        engine=FindingEngine.trivy, rule_id="CVE-2023-43804", severity=FindingSeverity.high,
        message="urllib3", file_path="requirements.txt", start_line=3, end_line=3,
        raw_output={"PkgName": "urllib3"},
    )
    hits = [{"VulnerabilityID": "CVE-2023-43804", "PkgName": "urllib3", "_target": "poetry.lock"}]
    monkeypatch.setattr(trivy_engine, "run_trivy", lambda tree: {})
    monkeypatch.setattr(trivy_engine, "iter_vulnerabilities", lambda results: hits)
    assert regression._trivy_cleared(finding, tmp_path) is True

    hits.append({"VulnerabilityID": "CVE-2023-43804", "PkgName": "urllib3", "_target": "requirements.txt"})
    assert regression._trivy_cleared(finding, tmp_path) is False
