"""Tests for RF-LLM-01 secret redaction before LLM invocation (invariant 6)."""

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.redact import redact_secrets_for_llm


def _f(engine: FindingEngine, rule_id: str, start_line: int, end_line: int | None = None):
    return Finding(
        engine=engine, severity=FindingSeverity.high, rule_id=rule_id,
        message="x", file_path="f", start_line=start_line,
        end_line=end_line if end_line is not None else start_line,
        language=None, raw_output={},
    )


def test_gitleaks_secret_literal_is_redacted_before_llm_sees_it():
    """Core invariant: the real credential never crosses the LLM boundary."""
    unit = (
        'import os\n'
        '\n'
        'DB_PASSWORD = "abril123"\n'
        'other = "harmless"\n'
    )
    finding = _f(FindingEngine.gitleaks, "generic-api-key", start_line=3)
    out = redact_secrets_for_llm(unit, unit_start_line=1, finding=finding)
    assert '"abril123"' not in out
    assert '"<REDACTED:generic-api-key>"' in out
    # The variable name and surrounding structure are preserved
    assert 'DB_PASSWORD = ' in out
    # Lines OUTSIDE the finding range are untouched
    assert 'other = "harmless"' in out


def test_semgrep_findings_are_not_redacted():
    """Only Gitleaks findings carry a credential-shaped literal we must hide.
    SAST findings describe code structure; redacting their string literals
    would strip meaning the LLM needs (ex: regex patterns, format strings)."""
    unit = 'query = "SELECT * FROM users WHERE id=" + user_id\n'
    finding = _f(FindingEngine.semgrep, "python.sqli", start_line=1)
    out = redact_secrets_for_llm(unit, unit_start_line=1, finding=finding)
    # SQL string literal preserved intact
    assert '"SELECT * FROM users WHERE id="' in out


def test_redaction_translates_file_line_to_unit_line():
    """The finding's start_line is 1-indexed in the ORIGINAL file. If the
    target unit begins at line 50, a finding on line 55 should redact unit
    line 6 — not unit line 55 (which likely doesn't exist)."""
    unit = (
        'def handler():\n'       # unit line 1  → file line 50
        '    conn_str = "very-secret-password"\n'   # unit line 2 → file line 51
        '    return conn_str\n'
    )
    finding = _f(FindingEngine.gitleaks, "generic-api-key", start_line=51)
    out = redact_secrets_for_llm(unit, unit_start_line=50, finding=finding)
    assert '"very-secret-password"' not in out
    assert '"<REDACTED:generic-api-key>"' in out


def test_multiline_finding_redacts_all_lines_in_range():
    unit = (
        'KEY = (\n'
        '    "part-one-" +\n'
        '    "part-two"\n'
        ')\n'
    )
    finding = _f(FindingEngine.gitleaks, "key", start_line=2, end_line=3)
    out = redact_secrets_for_llm(unit, unit_start_line=1, finding=finding)
    assert '"part-one-"' not in out
    assert '"part-two"' not in out
    assert out.count('"<REDACTED:key>"') == 2


def test_single_quoted_literal_also_redacted():
    unit = "TOKEN = 'sk-live-abc123'\n"
    finding = _f(FindingEngine.gitleaks, "stripe-key", start_line=1)
    out = redact_secrets_for_llm(unit, unit_start_line=1, finding=finding)
    assert "'sk-live-abc123'" not in out
    assert '<REDACTED:stripe-key>' in out


def test_line_before_finding_is_untouched():
    """Regression guard: don't over-redact; strings on earlier lines must survive."""
    unit = (
        'DEFAULT_NAME = "safe default"\n'
        'PASSWORD = "shhhh"\n'
    )
    finding = _f(FindingEngine.gitleaks, "key", start_line=2)
    out = redact_secrets_for_llm(unit, unit_start_line=1, finding=finding)
    assert '"safe default"' in out
    assert '"shhhh"' not in out
