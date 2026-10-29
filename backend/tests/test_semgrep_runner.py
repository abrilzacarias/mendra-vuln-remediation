"""
Tests for the Semgrep engine runner (RF-SAST-01).
Semgrep must be installed: pip install semgrep
"""

import shutil

import pytest

from app.engines.semgrep import (
    _extract_cwe_id,
    _extract_cwe_name,
    _normalize_severity,
    parse_finding,
    run_semgrep,
)
from app.models.finding import FindingSeverity


@pytest.fixture
def vulnerable_repo(tmp_path):
    """Copy the vulnerable fixture into a temp directory for scanning."""
    import shutil as _shutil
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures" / "vulnerable_app.py"
    _shutil.copy(fixture, tmp_path / "vulnerable_app.py")
    return tmp_path


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_semgrep_returns_findings(vulnerable_repo):
    findings = run_semgrep(vulnerable_repo)
    assert len(findings) > 0, "Expected at least one finding in the vulnerable fixture"


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_semgrep_finding_has_required_fields(vulnerable_repo):
    findings = run_semgrep(vulnerable_repo)
    assert len(findings) > 0
    f = findings[0]
    assert "check_id" in f
    assert "path" in f
    assert "start" in f
    assert "end" in f
    assert "extra" in f


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_semgrep_detects_command_injection(vulnerable_repo):
    findings = run_semgrep(vulnerable_repo)
    rule_ids = {f["check_id"] for f in findings}
    # At least one rule should reference OS command injection / subprocess
    assert any("exec" in r.lower() or "injection" in r.lower() or "subprocess" in r.lower()
               for r in rule_ids), f"Expected an injection-related rule, got: {rule_ids}"


# ── unit tests for helpers (no semgrep binary needed) ────────────────────────


def test_extract_cwe_id_from_string():
    assert _extract_cwe_id({"cwe": "CWE-78: OS Command Injection"}) == "CWE-78"


def test_extract_cwe_id_from_list():
    assert _extract_cwe_id({"cwe": ["CWE-89: SQL Injection"]}) == "CWE-89"


def test_extract_cwe_id_missing():
    assert _extract_cwe_id({}) is None


def test_extract_cwe_name():
    assert _extract_cwe_name({"cwe": "CWE-78: OS Command Injection"}) == "OS Command Injection"


def test_extract_cwe_name_missing():
    assert _extract_cwe_name({}) is None


def test_normalize_severity_warning():
    assert _normalize_severity("WARNING") == FindingSeverity.medium


def test_normalize_severity_error():
    assert _normalize_severity("ERROR") == FindingSeverity.high


def test_normalize_severity_unknown_defaults_to_info():
    assert _normalize_severity("UNKNOWN") == FindingSeverity.info


def test_parse_finding_stores_repo_relative_path_and_language(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "demo.py").write_text("import os\n")
    raw = {
        "check_id": "python.lang.security.audit.subprocess-shell-true",
        "path": str(tmp_path / "pkg" / "demo.py"),
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {"severity": "ERROR", "message": "m", "metadata": {}},
    }

    f = parse_finding(raw, "scan", "repo", repo_path=tmp_path)

    assert f.file_path == "pkg/demo.py"
    assert f.language == "python"
