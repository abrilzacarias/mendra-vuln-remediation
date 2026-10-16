"""Tests for RF-GATE-01 (pre-LLM filtering)."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.models.repository import Configuration
from app.remediation.gate import filter_findings


def _f(engine="semgrep", severity=FindingSeverity.high, file_path="a.py",
       start_line=1, cwe_id="CWE-78", rule_id="r1", raw_output=None) -> Finding:
    return Finding(
        engine=FindingEngine(engine),
        severity=severity,
        file_path=file_path,
        start_line=start_line,
        end_line=start_line,
        cwe_id=cwe_id,
        rule_id=rule_id,
        message="x",
        raw_output=raw_output or {},
    )


# ── severity threshold ──────────────────────────────────────────────────────


def test_severity_threshold_default_is_medium():
    findings = [
        _f(severity=FindingSeverity.critical, start_line=1),
        _f(severity=FindingSeverity.high, start_line=2),
        _f(severity=FindingSeverity.medium, start_line=3),
        _f(severity=FindingSeverity.low, start_line=4),
        _f(severity=FindingSeverity.info, start_line=5),
    ]
    kept = filter_findings(findings, config=None)
    assert len(kept) == 3  # critical, high, medium pass; low and info drop


def test_severity_threshold_from_config():
    cfg = Configuration(severity_threshold="HIGH", exclusion_paths=[], excluded_rules=[])
    findings = [
        _f(severity=FindingSeverity.high, start_line=1),
        _f(severity=FindingSeverity.medium, start_line=2),
    ]
    kept = filter_findings(findings, config=cfg)
    assert len(kept) == 1
    assert kept[0].severity == FindingSeverity.high


# ── engine confidence ──────────────────────────────────────────────────────


def test_semgrep_low_confidence_dropped():
    low_conf = _f(raw_output={"extra": {"metadata": {"confidence": "LOW"}}})
    high_conf = _f(raw_output={"extra": {"metadata": {"confidence": "HIGH"}}}, start_line=2)
    kept = filter_findings([low_conf, high_conf], config=None)
    assert len(kept) == 1
    assert kept[0].start_line == 2


def test_trivy_and_gitleaks_kept_regardless_of_confidence_field():
    trivy = _f(engine="trivy", raw_output={})
    gitleaks = _f(engine="gitleaks", raw_output={}, start_line=2)
    kept = filter_findings([trivy, gitleaks], config=None)
    assert len(kept) == 2


# ── exclusion lists ────────────────────────────────────────────────────────


def test_excluded_rule_dropped():
    cfg = Configuration(
        severity_threshold="LOW", exclusion_paths=[], excluded_rules=["r1"]
    )
    findings = [_f(rule_id="r1"), _f(rule_id="r2", start_line=2)]
    kept = filter_findings(findings, config=cfg)
    assert len(kept) == 1
    assert kept[0].rule_id == "r2"


def test_excluded_path_prefix_dropped():
    cfg = Configuration(
        severity_threshold="LOW", exclusion_paths=["tests/", "vendor/"], excluded_rules=[]
    )
    findings = [
        _f(file_path="app/main.py"),
        _f(file_path="tests/test_main.py", start_line=2),
        _f(file_path="vendor/lib.py", start_line=3),
    ]
    kept = filter_findings(findings, config=cfg)
    assert len(kept) == 1
    assert kept[0].file_path == "app/main.py"


# ── cross-engine deduplication ─────────────────────────────────────────────


def test_dedup_keeps_highest_severity():
    sem = _f(engine="semgrep", severity=FindingSeverity.medium, raw_output={})
    tri = _f(engine="trivy", severity=FindingSeverity.critical, raw_output={})
    kept = filter_findings([sem, tri], config=None)
    assert len(kept) == 1
    assert kept[0].engine == FindingEngine.trivy
    assert kept[0].severity == FindingSeverity.critical


def test_dedup_treats_different_cwe_as_distinct():
    a = _f(cwe_id="CWE-78", raw_output={})
    b = _f(cwe_id="CWE-89", raw_output={})
    kept = filter_findings([a, b], config=None)
    assert len(kept) == 2


def test_dedup_treats_different_lines_as_distinct():
    a = _f(start_line=1, raw_output={})
    b = _f(start_line=2, raw_output={})
    kept = filter_findings([a, b], config=None)
    assert len(kept) == 2


# ── full pipeline ──────────────────────────────────────────────────────────


def test_filters_apply_in_sequence():
    cfg = Configuration(
        severity_threshold="MEDIUM",
        exclusion_paths=["tests/"],
        excluded_rules=["skip-me"],
    )
    findings = [
        _f(severity=FindingSeverity.low),  # dropped by severity
        _f(rule_id="skip-me", start_line=2),  # dropped by rule exclusion
        _f(file_path="tests/x.py", start_line=3),  # dropped by path exclusion
        _f(start_line=4, raw_output={"extra": {"metadata": {"confidence": "LOW"}}}),  # dropped
        _f(start_line=5),  # kept
    ]
    kept = filter_findings(findings, config=cfg)
    assert len(kept) == 1
    assert kept[0].start_line == 5
