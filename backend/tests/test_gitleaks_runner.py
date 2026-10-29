"""Tests for the Gitleaks engine runner (RF-SEC-01). Gitleaks must be installed in PATH."""

import shutil
import subprocess
from pathlib import Path

import pytest

from app.engines.gitleaks import _mask, classify_history_only, parse_finding, run_gitleaks
from app.models.finding import FindingEngine, FindingSeverity


@pytest.fixture
def leaky_repo(tmp_path):
    """Set up a git repo with a committed secret so gitleaks has history to scan."""
    fixture = Path(__file__).parent / "fixtures" / "secrets" / "config_with_leak.py"
    target = tmp_path / "config.py"
    shutil.copy(fixture, target)

    # Minimal git init + commit so gitleaks has something to scan
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add config"], cwd=tmp_path, check=True)

    return tmp_path


# ── live-binary tests ────────────────────────────────────────────────────────


@pytest.mark.skipif(
    shutil.which("gitleaks") is None or shutil.which("git") is None,
    reason="gitleaks or git not installed",
)
def test_gitleaks_detects_secrets(leaky_repo):
    findings = run_gitleaks(leaky_repo)
    assert len(findings) > 0, "Expected gitleaks to detect at least one planted secret"


@pytest.mark.skipif(
    shutil.which("gitleaks") is None or shutil.which("git") is None,
    reason="gitleaks or git not installed",
)
def test_gitleaks_findings_have_rule_id(leaky_repo):
    findings = run_gitleaks(leaky_repo)
    for f in findings:
        assert "RuleID" in f
        assert "File" in f


# ── classify_history_only ────────────────────────────────────────────────────


@pytest.fixture
def repo_with_leak_then_fix(tmp_path):
    """Two commits: one introduces a secret, the second replaces it with an env
    var. The working tree is clean; the secret only survives in commit 1."""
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
    subprocess.run(["git", "commit", "-q", "-m", "add secret"], cwd=tmp_path, check=True)

    (tmp_path / "config.py").write_text(
        'import os\nSTRIPE = os.environ.get("STRIPE_KEY")\n', encoding="utf-8"
    )
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "move to env var"], cwd=tmp_path, check=True)
    return tmp_path


@pytest.fixture
def repo_with_live_leak(tmp_path):
    """A single-commit repo whose working tree still contains the secret."""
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
    subprocess.run(["git", "commit", "-q", "-m", "add secret"], cwd=tmp_path, check=True)
    return tmp_path


def test_classifier_marks_history_only_when_working_tree_is_clean(repo_with_leak_then_fix):
    findings = classify_history_only(repo_with_leak_then_fix)
    assert findings, "expected gitleaks to find the secret in history"
    assert all(f["history_only"] is True for f in findings), (
        "A secret that lives only in a prior commit (working tree already fixed) "
        "must be flagged history_only=True so the orchestrator skips the LLM."
    )


def test_classifier_marks_current_when_leak_is_still_in_working_tree(repo_with_live_leak):
    findings = classify_history_only(repo_with_live_leak)
    assert findings, "expected gitleaks to find the secret"
    assert all(f["history_only"] is False for f in findings), (
        "A secret still visible in the working tree is REMEDIABLE — the LLM "
        "should get the chance to patch it, so history_only must be False."
    )


# ── pure-function tests ──────────────────────────────────────────────────────


def test_mask_short_secret():
    assert _mask("abc") == "***"
    assert _mask("12345678") == "********"


def test_mask_long_secret_shows_only_edges():
    result = _mask("AKIAIOSFODNN7EXAMPLE")
    assert result.startswith("AKIA")
    assert result.endswith("MPLE")
    assert "IOSFODNN7EX" not in result  # middle is masked


def test_parse_finding_masks_secret_before_persistence():
    raw = {
        "RuleID": "aws-access-token",
        "Description": "AWS access key",
        "File": "config.py",
        "StartLine": 4,
        "EndLine": 4,
        "Secret": "AKIAIOSFODNN7EXAMPLE",
        "Match": "AKIAIOSFODNN7EXAMPLE",
    }
    f = parse_finding(raw, scan_run_id="sr1", repository_id="r1")
    assert f.engine == FindingEngine.gitleaks
    assert f.severity == FindingSeverity.high
    assert f.cwe_id == "CWE-798"
    assert "AKIAIOSFODNN7EXAMPLE" not in str(f.raw_output), "raw secret must be masked"
    assert f.raw_output["Secret"].startswith("AKIA") and f.raw_output["Secret"].endswith("MPLE")


def test_parse_finding_takes_language_from_the_file_extension():
    raw = {"RuleID": "stripe-access-token", "File": "pagos.py", "StartLine": 3, "EndLine": 3, "Secret": "sk_live_x"}
    assert parse_finding(raw, scan_run_id="sr1", repository_id="r1").language == "python"
