"""Tests for the Gitleaks engine runner (RF-SEC-01). Gitleaks must be installed in PATH."""

import shutil
import subprocess
from pathlib import Path

import pytest

from app.engines.gitleaks import _mask, parse_finding, run_gitleaks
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
