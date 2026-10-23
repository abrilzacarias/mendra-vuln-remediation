"""Tests for RF-VAL-02 (decision matrix)."""

from app.models.repository import Configuration
from app.remediation.decision import DEFAULT_AUTO_CONFIDENCE, Decision, decide
from app.remediation.regression import RegressionResult
from app.remediation.validator import ValidationResult


def _ok_validation(tests_pass=None):
    return ValidationResult(compiles=True, tests_pass=tests_pass)


def _ok_regression():
    return RegressionResult(rule_cleared=True, diff_in_scope=True)


# ── hard-gate failures → discard ──────────────────────────────────────────


def test_compile_fail_is_discard_regardless_of_confidence():
    r = decide(0.99, ValidationResult(compiles=False, tests_pass=None), _ok_regression())
    assert r.decision == Decision.discard


def test_rule_not_cleared_is_discard():
    r = decide(0.99, _ok_validation(), RegressionResult(rule_cleared=False, diff_in_scope=True))
    assert r.decision == Decision.discard


def test_diff_out_of_scope_is_discard():
    r = decide(0.99, _ok_validation(),
               RegressionResult(rule_cleared=True, diff_in_scope=False,
                                 out_of_scope_paths=["lines 1-3"]))
    assert r.decision == Decision.discard


# ── test failure → human review (not discard) ────────────────────────────


def test_test_fail_goes_to_human_review():
    r = decide(0.99, _ok_validation(tests_pass=False), _ok_regression())
    assert r.decision == Decision.human_review


# ── confidence modulates destination, never bypasses gates ────────────────


def test_high_confidence_with_passing_gates_is_auto_publish():
    r = decide(0.90, _ok_validation(), _ok_regression())
    assert r.decision == Decision.auto_publish


def test_medium_confidence_with_passing_gates_is_human_review():
    r = decide(0.70, _ok_validation(), _ok_regression())
    assert r.decision == Decision.human_review


def test_very_low_confidence_is_discard_even_with_passing_gates():
    r = decide(0.30, _ok_validation(), _ok_regression())
    assert r.decision == Decision.discard


# ── per-repo threshold override ──────────────────────────────────────────


def test_per_repo_threshold_overrides_default():
    cfg = Configuration(
        severity_threshold="LOW", confidence_threshold=0.95,
        exclusion_paths=[], excluded_rules=[],
    )
    # 0.90 would normally auto-publish; the stricter 0.95 threshold demotes it
    r = decide(0.90, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.human_review


def test_default_threshold_when_no_config():
    r = decide(DEFAULT_AUTO_CONFIDENCE + 0.01, _ok_validation(), _ok_regression())
    assert r.decision == Decision.auto_publish


def test_null_config_threshold_falls_back_to_canonical_default():
    """Regression: previously `Configuration.confidence_threshold` had a
    silent default of 0.7, which shadowed the canonical thesis value of 0.85.
    After the fix the column is nullable and `None` falls back explicitly."""
    cfg = Configuration(
        severity_threshold="LOW", confidence_threshold=None,
        exclusion_paths=[], excluded_rules=[],
    )
    # 0.80 is above the WRONG default (0.7) but BELOW the canonical 0.85.
    # Confirms the fallback resolved to 0.85, not 0.7.
    r = decide(0.80, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.human_review
    r = decide(DEFAULT_AUTO_CONFIDENCE + 0.01, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.auto_publish


# ── reasons are populated ─────────────────────────────────────────────────


def test_result_includes_reason_strings():
    r = decide(0.99, _ok_validation(), _ok_regression())
    assert len(r.reasons) >= 1
    assert any("confidence" in reason.lower() or "gates" in reason.lower() for reason in r.reasons)
