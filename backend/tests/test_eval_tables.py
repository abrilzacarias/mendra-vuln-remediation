"""eval.tables: statistics and the denominators fixed in Paso 3."""

import pytest

from eval import tables


def test_describe_reports_mean_median_sd_and_iqr():
    d = tables.describe([1, 2, 3, 4, 10])
    assert (d["mean"], d["median"], d["q1"], d["q3"], d["iqr"]) == (4, 3, 2, 4, 2)
    assert d["sd"] == pytest.approx(3.536, abs=1e-3)
    assert tables.describe([5])["sd"] is None
    assert tables.describe([])["n"] == 0


def _rec(case, outcome, decision="publish", compiles=True, can_fix=True, suite_decision=None, rep=1):
    return {"track": "sca", "condition": "known_finding", "rep": rep, "case_id": case, "outcome": outcome,
            "outcome_label": tables.OUTCOMES[outcome], "patch": {"can_fix": can_fix},
            "validation": {"compiles": compiles}, "decision": {"decision": decision},
            "decision_with_suite": {"decision": suite_decision} if suite_decision else None}


def test_denominators_follow_paso_3():
    records = [
        _rec("a", 5, suite_decision="publish"),
        _rec("b", 4, decision="publish_draft", suite_decision="discard"),
        _rec("c", 2, decision="discard", can_fix=False, compiles=None),
        _rec("d", 3, decision="discard", compiles=False),
    ]
    rows = {v["variable"]: v for v in tables.variables(records)}
    assert (rows["abstention_total (1+2)"]["n"], rows["abstention_total (1+2)"]["of"]) == (1, 4)
    assert (rows["syntactic_validity"]["n"], rows["syntactic_validity"]["of"]) == (2, 3)
    assert (rows["functional_adequacy"]["n"], rows["functional_adequacy"]["of"]) == (1, 4)
    assert (rows["destination_discard"]["n"], rows["destination_discard"]["of"]) == (1, 3)
    assert (rows["publication_precision"]["n"], rows["publication_precision"]["of"]) == (1, 2)
    assert rows["published_but_suite_would_discard"]["n"] == 1
    assert rows["outcome_5_adequate"]["ci95"][0] > 0


def test_repetitions_are_never_pooled_and_consistency_is_counted():
    records = [_rec("a", 5, rep=1), _rec("a", 4, rep=2), _rec("a", 5, rep=3)]
    reps = {v["rep"] for v in tables.variables(records)}
    assert reps == {1, 2, 3}
    assert tables.consistency(records)[0]["consistent"] == 0
