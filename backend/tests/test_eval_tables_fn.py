"""tables.py over synthetic fn records — exercises the function-level branches
(label, repetitions, per-case table) without running any container."""

from eval import tables


def _rec(condition, rep, outcome, **extra):
    rec = {
        "track": "fn", "case_id": "c1", "condition": condition, "rep": rep,
        "outcome": outcome, "outcome_label": tables.OUTCOMES[outcome], "cwe": "CWE-94",
        "label": "CWE-94", "deterministic": False,
        "patch": {"can_fix": outcome >= 3, "confidence": 0.9},
        "validation": {"compiles": outcome >= 3, "error": None},
        "decision": {"decision": "publish" if outcome == 5 else "discard",
                     "weak_signal": None, "reasons": ["r"], "discard_category": None},
        "decision_with_suite": {"decision": "publish" if outcome == 5 else "discard", "reasons": []},
        "minimality": {"added": 2, "removed": 1, "files": 1},
        "reference": {"added": 5, "removed": 1, "files": 1},
        "time_to_decision_s": 1.2, "stage_s": {"detection": 0.1, "remediation": 1.0},
        "outcome_cause": None if outcome == 5 else "tests fail after the patch: safety 1/2",
    }
    rec.update(extra)
    return rec


# known_finding adequate in both repetitions; production detected then adequate.
RECORDS = [
    _rec("known_finding", 1, 5), _rec("known_finding", 2, 5),
    _rec("production", 1, 5, detected=True), _rec("production", 2, 4, detected=True,
                                                  decision={"decision": "discard", "weak_signal": None,
                                                            "reasons": ["r"], "discard_category": None}),
]
CASES = {"c1": {"id": "c1", "cwe": "CWE-94", "function_name": "evaluate_expression"}}


def test_variables_cover_both_conditions():
    rows = tables.variables(RECORDS)
    conditions = {r["condition"] for r in rows}
    assert conditions == {"known_finding", "production"}
    # functional adequacy is a per-case proportion and must be present.
    assert any(r["variable"] == "functional_adequacy" for r in rows)
    # detection is recorded only for the production condition.
    detect = [r for r in rows if r["variable"] == "engine_detected_case"]
    assert detect and all(r["condition"] == "production" for r in detect)


def test_case_table_uses_cwe_label_and_joined_outcomes():
    rows = tables.case_table(RECORDS, CASES)
    known = next(r for r in rows if r["condition"] == "known_finding")
    assert known["label"] == "CWE-94 evaluate_expression"
    assert known["track"] == "fn"
    assert "r1:5" in known["outcomes"] and "r2:5" in known["outcomes"]
    prod = next(r for r in rows if r["condition"] == "production")
    assert prod["detected_in_production"] is True
    assert "r2:4" in prod["outcomes"]


def test_consistency_counts_two_repetitions():
    rows = [r for r in tables.consistency(RECORDS)]
    known = next(r for r in rows if r["condition"] == "known_finding")
    assert known["consistent"] == 1       # both reps outcome 5
    prod = next(r for r in rows if r["condition"] == "production")
    assert prod["consistent"] == 0        # r1=5, r2=4 disagree


def test_times_and_failure_classes_do_not_crash():
    assert tables.times(RECORDS)
    classes = tables.failure_classes(RECORDS)
    assert any(f["outcome"] == 4 for f in classes)
