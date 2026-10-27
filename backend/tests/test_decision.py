"""Tests for RF-VAL-02 (decision matrix)."""

from app.models.repository import Configuration
from app.remediation.decision import (
    DEFAULT_AUTO_CONFIDENCE,
    DEFAULT_MIN_CONFIDENCE,
    WEAK_CONFIDENCE,
    WEAK_TESTS,
    Decision,
    decide,
)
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


def test_rule_not_evaluated_does_not_block():
    """Oracle condition: no originating rule, rule_cleared=None."""
    r = decide(0.99, _ok_validation(), RegressionResult(rule_cleared=None, diff_in_scope=True))
    assert r.decision == Decision.publish


# ── weak signals → publish_draft ──────────────────────────────────────────


def test_test_fail_goes_to_draft_with_tests_as_weak_signal():
    r = decide(0.99, _ok_validation(tests_pass=False), _ok_regression())
    assert r.decision == Decision.publish_draft
    assert r.weak_signal == WEAK_TESTS
    assert r.confidence == 0.99


def test_medium_confidence_goes_to_draft_with_confidence_as_weak_signal():
    r = decide(0.70, _ok_validation(), _ok_regression())
    assert r.decision == Decision.publish_draft
    assert r.weak_signal == WEAK_CONFIDENCE


def test_high_confidence_with_passing_gates_is_publish():
    r = decide(0.90, _ok_validation(), _ok_regression())
    assert r.decision == Decision.publish
    assert r.weak_signal is None


# ── minimum confidence is a floor for every MR, draft included ────────────


def test_very_low_confidence_is_discard_even_with_passing_gates():
    r = decide(0.30, _ok_validation(), _ok_regression())
    assert r.decision == Decision.discard


def test_low_confidence_with_failing_test_is_discard_not_draft():
    r = decide(0.30, _ok_validation(tests_pass=False), _ok_regression())
    assert r.decision == Decision.discard


def test_minimum_threshold_is_inclusive():
    assert decide(DEFAULT_MIN_CONFIDENCE, _ok_validation(), _ok_regression()).decision == Decision.publish_draft


# ── per-repo threshold override ──────────────────────────────────────────


def test_per_repo_threshold_overrides_default():
    cfg = Configuration(
        severity_threshold="LOW", confidence_threshold=0.95,
        exclusion_paths=[], excluded_rules=[],
    )
    r = decide(0.90, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.publish_draft


def test_default_threshold_when_no_config():
    r = decide(DEFAULT_AUTO_CONFIDENCE + 0.01, _ok_validation(), _ok_regression())
    assert r.decision == Decision.publish


def test_null_config_threshold_falls_back_to_canonical_default():
    """Regression: previously `Configuration.confidence_threshold` had a
    silent default of 0.7, which shadowed the canonical thesis value of 0.85."""
    cfg = Configuration(
        severity_threshold="LOW", confidence_threshold=None,
        exclusion_paths=[], excluded_rules=[],
    )
    r = decide(0.80, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.publish_draft
    r = decide(DEFAULT_AUTO_CONFIDENCE + 0.01, _ok_validation(), _ok_regression(), config=cfg)
    assert r.decision == Decision.publish


def test_result_includes_reason_strings():
    r = decide(0.99, _ok_validation(), _ok_regression())
    assert len(r.reasons) >= 1
    assert any("confidence" in reason.lower() or "gates" in reason.lower() for reason in r.reasons)
