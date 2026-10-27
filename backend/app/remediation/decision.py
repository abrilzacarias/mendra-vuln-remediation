"""RF-VAL-02 — decision matrix.

Combines model confidence with VAL-01 and GATE-02 to resolve one of three
destinations. Confidence NEVER decides on its own (R7 mitigation). Any hard
gate failure (compile fails, rule not cleared, diff out of scope) blocks
publication regardless of confidence.

- publish:       normal MR.
- publish_draft: Draft MR labelled `mendra::baja-confianza`, with a notice
                 naming the weak signal (confidence or associated test).
- discard:       not published; the reason is logged and listed in the
                 summary comment on the originating MR.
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
    publish = "publish"
    publish_draft = "publish_draft"
    discard = "discard"


# Which signal sent a patch to publish_draft. Read by the MR notice.
WEAK_CONFIDENCE = "confidence"
WEAK_TESTS = "tests"


@dataclass
class DecisionResult:
    decision: Decision
    reasons: list[str]
    confidence: float | None = None
    weak_signal: str | None = None


# Canonical thesis thresholds (RF-VAL-02). Overridden per-repo via
# Configuration.confidence_threshold; a NULL/zero override falls back here
# so the default lives in exactly one place.
DEFAULT_AUTO_CONFIDENCE = 0.85  # at/above → publish if gates pass
DEFAULT_MIN_CONFIDENCE = 0.5    # below → discard


def decide(
    confidence: float,
    validation: ValidationResult,
    regression: RegressionResult,
    config: Configuration | None = None,
) -> DecisionResult:
    override = config.confidence_threshold if config else None
    auto_threshold = override if override else DEFAULT_AUTO_CONFIDENCE
    min_threshold = DEFAULT_MIN_CONFIDENCE

    def result(decision: Decision, reason: str, weak: str | None = None) -> DecisionResult:
        log.info("decision.resolved", decision=decision.value, reasons=[reason])
        return DecisionResult(decision=decision, reasons=[reason], confidence=confidence, weak_signal=weak)

    # --- hard gates: a single failure here = discard ---
    if validation.compiles is False:
        return result(Decision.discard, "VAL-01 fail: patch does not compile")

    if regression.rule_cleared is False:
        return result(Decision.discard, "GATE-02 fail: originating rule still fires on patched code")

    if regression.diff_in_scope is False:
        return result(Decision.discard,
                      f"GATE-02 fail: diff touches lines outside scope: {regression.out_of_scope_paths}")

    # The minimum is a floor for every published patch, draft included.
    if confidence < min_threshold:
        return result(Decision.discard, f"confidence {confidence:.2f} below minimum {min_threshold:.2f}")

    # A failing associated test is a strong signal, but a reviewer may still
    # salvage the patch, so it lands as a draft rather than being thrown away.
    if validation.tests_pass is False:
        return result(Decision.publish_draft, "VAL-01: associated test fails after patch", WEAK_TESTS)

    if confidence < auto_threshold:
        return result(
            Decision.publish_draft,
            f"gates passed, confidence {confidence:.2f} below publish threshold {auto_threshold:.2f}",
            WEAK_CONFIDENCE,
        )

    return result(
        Decision.publish,
        f"gates passed, confidence {confidence:.2f} >= publish threshold {auto_threshold:.2f}",
    )
