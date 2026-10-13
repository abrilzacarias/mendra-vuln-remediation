"""Tests for the Trivy engine runner (RF-SCA-01). Trivy must be installed in PATH."""

import shutil
from pathlib import Path

import pytest

from app.engines.trivy import (
    _first_cwe,
    iter_vulnerabilities,
    parse_dependency,
    parse_finding,
    run_trivy,
)
from app.models.finding import FindingEngine, FindingSeverity


@pytest.fixture
def vulnerable_deps_repo(tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "vulnerable_deps" / "requirements.txt"
    shutil.copy(fixture, tmp_path / "requirements.txt")
    return tmp_path


# ── live-binary tests ────────────────────────────────────────────────────────


@pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not installed")
def test_trivy_reports_vulnerabilities(vulnerable_deps_repo):
    output = run_trivy(vulnerable_deps_repo)
    vulns = iter_vulnerabilities(output)
    assert len(vulns) > 0, "Expected trivy to find vulnerabilities in the fixture manifest"


@pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not installed")
def test_trivy_vulns_have_expected_fields(vulnerable_deps_repo):
    output = run_trivy(vulnerable_deps_repo)
    vulns = iter_vulnerabilities(output)
    assert len(vulns) > 0
    v = vulns[0]
    assert v.get("VulnerabilityID", "").startswith("CVE-")
    assert v.get("PkgName")
    assert v.get("Severity")


# ── pure-function tests (no binary) ──────────────────────────────────────────


def test_iter_vulnerabilities_flattens_nested_results():
    output = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2", "PkgName": "b", "Severity": "LOW"},
                ],
            },
            {"Target": "package.json", "Type": "npm", "Vulnerabilities": []},
        ]
    }
    flat = iter_vulnerabilities(output)
    assert len(flat) == 2
    assert flat[0]["_target"] == "requirements.txt"
    assert flat[0]["_ecosystem"] == "pip"


def test_iter_vulnerabilities_handles_missing_results():
    assert iter_vulnerabilities({}) == []
    assert iter_vulnerabilities({"Results": None}) == []


def test_parse_dependency():
    vuln = {
        "PkgName": "requests",
        "InstalledVersion": "2.19.0",
        "FixedVersion": "2.20.0",
        "_target": "requirements.txt",
        "_ecosystem": "pip",
    }
    dep = parse_dependency(vuln)
    assert dep.name == "requests"
    assert dep.version == "2.19.0"
    assert dep.fixed_version == "2.20.0"
    assert dep.ecosystem == "pip"


def test_parse_finding_maps_severity_and_engine():
    vuln = {
        "VulnerabilityID": "CVE-2018-18074",
        "PkgName": "requests",
        "Severity": "HIGH",
        "Title": "Requests sends auth info to third-party redirect targets",
        "CweIDs": ["CWE-200"],
        "_target": "requirements.txt",
        "_ecosystem": "pip",
    }
    f = parse_finding(vuln, scan_run_id="sr1", repository_id="r1", dependency_id="d1")
    assert f.engine == FindingEngine.trivy
    assert f.severity == FindingSeverity.high
    assert f.cwe_id == "CWE-200"
    assert f.rule_id == "CVE-2018-18074"
    assert f.dependency_id == "d1"


def test_first_cwe_handles_variants():
    assert _first_cwe(["CWE-200"]) == "CWE-200"
    assert _first_cwe(["CWE-200: Information Exposure"]) == "CWE-200"
    assert _first_cwe([]) is None
