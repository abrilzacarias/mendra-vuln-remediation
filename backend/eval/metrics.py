"""Chapter VI remediation metrics over run_eval records, one track at a time.

Denominators (fixed by the evaluation design, do not change silently):
- outcome distribution, abstention rate, functional adequacy: over CASES
- syntactic validity, destination: over PROPOSED patches (can_fix=true)
- minimality: over proposed patches with a non-empty reference fix

Infrastructure errors (unprepared workspace, crash, Ollama transport failure)
are not evidence about Mendra: they are counted and left out of every
denominator. Context overflow, timeouts and malformed output ARE pipeline
outcomes and stay in, each as its own category, never folded into abstention.
"""

from __future__ import annotations

import difflib
import re
from math import sqrt
from statistics import median
from typing import Any

OUTCOMES = ("proposed", "abstention", "context_overflow", "timeout", "malformed")
DECISIONS = ("publish", "publish_draft", "discard")
DISCARD_REASONS = ("scope", "rule", "compile", "confidence")
FIX_SCOPES = ("intra-function", "inter-function", "cross-file")
_Z95 = 1.959964
_TEST_PART = re.compile(r"^(tests?|testing)$")


# ── primitives ──────────────────────────────────────────────────────────────


def wilson(num: int, den: int) -> list[float] | None:
    """95% Wilson score interval. Unlike the normal approximation it stays
    inside [0, 1] and is informative at 0/n and n/n, which small samples hit."""
    if not den:
        return None
    p = num / den
    centre = (p + _Z95 ** 2 / (2 * den)) / (1 + _Z95 ** 2 / den)
    half = _Z95 * sqrt(p * (1 - p) / den + _Z95 ** 2 / (4 * den ** 2)) / (1 + _Z95 ** 2 / den)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def proportion(num: int, den: int) -> dict[str, Any]:
    return {"n": num, "of": den, "rate": round(num / den, 4) if den else None, "ci95": wilson(num, den)}


def distribution(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "median": None, "min": None, "max": None}
    return {"n": len(values), "median": round(median(values), 3),
            "min": round(min(values), 3), "max": round(max(values), 3)}


def diff_counts(old: str, new: str) -> tuple[int, int]:
    """(lines added, lines removed) between two file contents, like `git diff --numstat`."""
    added = removed = 0
    sm = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return added, removed


def is_test_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    return (any(_TEST_PART.match(p) for p in parts[:-1])
            or name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py")


def major_version(version: str | None) -> int | None:
    m = re.match(r"\s*v?(\d+)", version or "")
    return int(m.group(1)) if m else None


# ── record predicates ───────────────────────────────────────────────────────


def is_error(r: dict[str, Any]) -> bool:
    return bool(r.get("error")) or r.get("outcome") == "error"


def is_proposed(r: dict[str, Any]) -> bool:
    return r.get("outcome") == "proposed"


def minimality_ratio(r: dict[str, Any]) -> float | None:
    """(Mendra added+removed) / (maintainers' added+removed). None if either side is missing or the reference is empty."""
    if r.get("mendra_added") is None or not (r.get("ref_added") or r.get("ref_removed")):
        return None
    return round((r["mendra_added"] + r["mendra_removed"]) / (r["ref_added"] + r["ref_removed"]), 4)


# ── aggregates ──────────────────────────────────────────────────────────────


def summarize_track(records: list[dict[str, Any]]) -> dict[str, Any]:
    errors = [r for r in records if is_error(r)]
    cases = [r for r in records if not is_error(r)]
    proposed = [r for r in cases if is_proposed(r)]
    n = len(cases)
    adequacy_verified = [r for r in cases if r.get("functional_adequate") is not None]

    return {
        "cases": n,
        "errors": [{"id": r["id"], "error": r.get("error") or r.get("outcome_reason")} for r in errors],
        "outcomes": {o: proportion(sum(1 for r in cases if r.get("outcome") == o), n) for o in OUTCOMES},
        "abstention_rate": proportion(sum(1 for r in cases if r.get("outcome") == "abstention"), n),
        "abstention_reasons": [{"id": r["id"], "reason": r.get("outcome_reason")}
                               for r in cases if r.get("outcome") == "abstention"],
        "syntactic_validity": proportion(sum(1 for r in proposed if r.get("syntactic_valid") is True), len(proposed)),
        "syntactic_unverified": sum(1 for r in proposed if r.get("syntactic_valid") is None),
        "functional_adequacy": proportion(sum(1 for r in cases if r.get("functional_adequate") is True), n),
        "functional_adequacy_unverifiable": n - len(adequacy_verified),
        "minimality": minimality(proposed),
        "destination": destination(proposed),
        "destination_x_adequacy": cross_table(proposed),
        "time_to_decision_s": distribution([r["time_to_decision_s"] for r in cases
                                            if r.get("time_to_decision_s") is not None]),
        "stage_s": {stage: distribution(vals) for stage, vals in _stage_values(cases).items()},
        "secondary": {
            "explanation_nonempty": proportion(sum(1 for r in proposed if r.get("explanation_nonempty")),
                                               len(proposed)),
            "cwe_match": proportion(sum(1 for r in cases if r.get("cwe_match") is True),
                                    sum(1 for r in cases if r.get("cwe_match") is not None)),
            "confidence": distribution([r["confidence"] for r in proposed if r.get("confidence") is not None]),
        },
        "major_bumps": proportion(sum(1 for r in proposed if r.get("major_bump") is True),
                                  sum(1 for r in proposed if r.get("major_bump") is not None)),
    }


def summarize_by_scope(records: list[dict[str, Any]]) -> dict[str, Any]:
    return {s: summarize_track([r for r in records if r.get("fix_scope") == s]) for s in FIX_SCOPES}


def minimality(proposed: list[dict[str, Any]]) -> dict[str, Any]:
    with_ref = [r for r in proposed if minimality_ratio(r) is not None]
    return {
        "patches": len(with_ref),
        "mendra_added": distribution([r["mendra_added"] for r in with_ref]),
        "mendra_removed": distribution([r["mendra_removed"] for r in with_ref]),
        "mendra_files": distribution([r["mendra_files"] for r in with_ref]),
        "ref_added": distribution([r["ref_added"] for r in with_ref]),
        "ref_removed": distribution([r["ref_removed"] for r in with_ref]),
        "ref_files": distribution([r["ref_files"] for r in with_ref]),
        "lines_ratio": distribution([minimality_ratio(r) for r in with_ref]),
    }


def destination(proposed: list[dict[str, Any]]) -> dict[str, Any]:
    discards = [r for r in proposed if r.get("decision") == "discard"]
    return {
        **{d: proportion(sum(1 for r in proposed if r.get("decision") == d), len(proposed)) for d in DECISIONS},
        "discard_reasons": {k: sum(1 for r in discards if r.get("discard_reason") == k) for k in DISCARD_REASONS},
    }


def cross_table(proposed: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """destination × functional adequacy over proposed patches: does the
    decision matrix publish the adequate ones and discard the rest?"""
    key = {True: "adequate", False: "not_adequate", None: "unverifiable"}
    table = {d: {"adequate": 0, "not_adequate": 0, "unverifiable": 0} for d in DECISIONS}
    for r in proposed:
        if r.get("decision") in table:
            table[r["decision"]][key[r.get("functional_adequate")]] += 1
    return table


def _stage_values(records: list[dict[str, Any]]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    for r in records:
        for stage, secs in (r.get("stage_s") or {}).items():
            out.setdefault(stage, []).append(secs)
    return out
