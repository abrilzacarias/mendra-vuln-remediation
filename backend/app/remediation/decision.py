"""RF-VAL-02 — decision matrix.

Combines model confidence with VAL-01 and GATE-02 to resolve one of three
destinations. Confidence NEVER decides on its own (R7 mitigation). Any hard
gate failure (compile fails, rule not cleared, diff out of scope) blocks
publication regardless of confidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

import structlog

from app.models.repository import Configuration
from app.remediation.regression import RegressionResult
from app.remediation.validator import ValidationResult

log = structlog.get_logger()


class Decision(str, Enum):
    auto_publish = "auto_publish"
    human_review = "human_review"
    discard = "discard"


@dataclass
class DecisionResult:
    decision: Decision
    reasons: list[str]


# Canonical thesis thresholds (RF-VAL-02). Overridden per-repo via
# Configuration.confidence_threshold; a NULL/zero override falls back here
# so the default lives in exactly one place.
DEFAULT_AUTO_CONFIDENCE = 0.85  # at/above → auto-publish if gates pass
DEFAULT_MIN_CONFIDENCE = 0.5    # below → discard without human review


def decide(
    confidence: float,
    validation: ValidationResult,
    regression: RegressionResult,
    config: Configuration | None = None,
) -> DecisionResult:
    """Apply the decision matrix. See the state-machine notes below for the full table."""
    override = config.confidence_threshold if config else None
    auto_threshold = override if override else DEFAULT_AUTO_CONFIDENCE
    min_threshold = DEFAULT_MIN_CONFIDENCE

    reasons: list[str] = []

    # --- hard gates: a single failure here = discard ---
    if validation.compiles is False:
        reasons.append("VAL-01 fail: patch does not compile")
        return _log_and_return(Decision.discard, reasons)

    if regression.rule_cleared is False:
        reasons.append("GATE-02 fail: originating rule still fires on patched code")
        return _log_and_return(Decision.discard, reasons)

    if regression.diff_in_scope is False:
        reasons.append(f"GATE-02 fail: diff touches lines outside scope: {regression.out_of_scope_paths}")
        return _log_and_return(Decision.discard, reasons)

    # --- test gate: fail is a strong signal but we send to human review, not discard ---
    if validation.tests_pass is False:
        reasons.append("VAL-01: associated test fails after patch — refer to human review")
        return _log_and_return(Decision.human_review, reasons)

    # --- confidence gate (R7: confidence never decides alone, but it modulates destination) ---
    if confidence < min_threshold:
        reasons.append(f"confidence {confidence:.2f} below minimum {min_threshold:.2f}")
        return _log_and_return(Decision.discard, reasons)

    if confidence < auto_threshold:
        reasons.append(
            f"gates passed, confidence {confidence:.2f} below auto-publish threshold {auto_threshold:.2f}"
        )
        return _log_and_return(Decision.human_review, reasons)

    # All gates passed and confidence >= auto threshold.
    reasons.append(
        f"gates passed, confidence {confidence:.2f} >= auto-publish threshold {auto_threshold:.2f}"
    )
    return _log_and_return(Decision.auto_publish, reasons)


def _log_and_return(decision: Decision, reasons: list[str]) -> DecisionResult:
    log.info("decision.resolved", decision=decision.value, reasons=reasons)
    return DecisionResult(decision=decision, reasons=reasons)
