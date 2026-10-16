"""Tests for the deterministic SCA bumper (replaces LLM for Trivy findings)."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.context import apply_patch
from app.remediation.sca_bumper import _first_version, _rewrite_version, propose_sca_bump


def _trivy_finding(tmp_path, pkg, installed, fixed_version, start_line=1):
    (tmp_path / "requirements.txt").write_text(
        f"Django==2.2.0\n{pkg}=={installed}\nrequests==2.19.0\n"
    )
    return Finding(
        engine=FindingEngine.trivy, severity=FindingSeverity.high,
        rule_id="CVE-2018-0001", cwe_id="CWE-20", message="x",
        file_path="requirements.txt", start_line=start_line, end_line=start_line,
        language="pip",
        raw_output={
            "PkgName": pkg, "InstalledVersion": installed,
            "FixedVersion": fixed_version, "VulnerabilityID": "CVE-2018-0001",
        },
    )


# ── propose_sca_bump ────────────────────────────────────────────────────────


def test_bump_rewrites_requirements_line(tmp_path):
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version="0.12.3", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is True
    assert patch.confidence == 0.95
    assert "0.12.3" in patch.fixed_code
    assert "Flask" in patch.fixed_code


def test_bump_abstains_when_no_fixed_version(tmp_path):
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version="", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is False
    assert "fixedversion" in patch.residual_risk.lower() or "no known patched" in patch.residual_risk.lower()


def test_bump_handles_range_syntax(tmp_path):
    # Trivy sometimes reports FixedVersion as a range like ">=2.0.0"
    f = _trivy_finding(tmp_path, pkg="Flask", installed="0.12.2", fixed_version=">=2.0.0", start_line=2)
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is True
    assert "2.0.0" in patch.fixed_code


def test_bump_abstains_when_manifest_missing(tmp_path):
    f = Finding(
        engine=FindingEngine.trivy, severity=FindingSeverity.high,
        rule_id="CVE-x", cwe_id="CWE-20", message="x",
        file_path="nope.txt", start_line=1, end_line=1, language="pip",
        raw_output={"PkgName": "Flask", "FixedVersion": "1.0.0"},
    )
    patch = propose_sca_bump(f, tmp_path)
    assert patch.can_fix is False


# ── helpers ─────────────────────────────────────────────────────────────────


def test_first_version_picks_from_range():
    assert _first_version(">=2.0.0, <3.0.0") == "2.0.0"
    assert _first_version("1.2.3") == "1.2.3"
    assert _first_version("1.2.3.post1") == "1.2.3.post1"
    assert _first_version("no version here") is None


def test_rewrite_version_handles_pins():
    assert _rewrite_version("Flask==0.12.2", "Flask", "0.12.2", "0.12.3") == "Flask==0.12.3"


def test_rewrite_version_handles_range_operator():
    # When the exact installed version string is present, replace it in place
    # — preserving whatever operator the user chose.
    assert _rewrite_version("Flask>=0.12.0", "Flask", "0.12.0", "2.0.0") == "Flask>=2.0.0"


def test_rewrite_version_falls_back_to_regex_when_installed_version_not_literal():
    # When Trivy says installed=0.12.0 but the line has it in a different form
    assert _rewrite_version("Flask ~= 1.0", "Flask", "0.12.0", "2.0.0") == "Flask == 2.0.0"


# ── apply_patch (splice helper) ─────────────────────────────────────────────


def test_apply_patch_splices_middle_lines():
    original = "a\nb\nc\nd\ne\n"
    patched = apply_patch(original, "BBB\n", start_line=2, end_line=2)
    assert patched == "a\nBBB\nc\nd\ne\n"


def test_apply_patch_handles_range_replacement():
    original = "a\nb\nc\nd\ne\n"
    patched = apply_patch(original, "BC\n", start_line=2, end_line=3)
    assert patched == "a\nBC\nd\ne\n"


def test_apply_patch_zero_range_returns_fixed_as_whole():
    original = "a\nb\nc\n"
    patched = apply_patch(original, "WHOLE\n", start_line=0, end_line=0)
    assert patched == "WHOLE\n"


def test_apply_patch_adds_trailing_newline():
    original = "a\nb\n"
    patched = apply_patch(original, "no newline", start_line=1, end_line=1)
    assert patched.endswith("\n")
