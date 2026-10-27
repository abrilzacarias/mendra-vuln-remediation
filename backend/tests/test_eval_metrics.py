"""Chapter VI metric arithmetic (eval.metrics) on small hand-made records."""

import pytest

from eval.metrics import (
    cross_table,
    diff_counts,
    distribution,
    is_test_path,
    major_version,
    minimality_ratio,
    summarize_by_scope,
    summarize_track,
    wilson,
)


def _rec(**kw):
    base = {
        "id": "c", "track": "sast", "fix_scope": "intra-function", "outcome": "proposed",
        "syntactic_valid": True, "functional_adequate": True, "decision": "publish", "discard_reason": None,
        "mendra_added": 2, "mendra_removed": 2, "mendra_files": 1, "ref_added": 4, "ref_removed": 4, "ref_files": 1,
        "time_to_decision_s": 10.0, "stage_s": {"llm": 6.0, "validation": 4.0}, "confidence": 0.9,
        "explanation_nonempty": True, "cwe_match": True, "error": None,
    }
    base.update(kw)
    return base


def _abst(**kw):
    return _rec(outcome="abstention", outcome_reason="spans two files", syntactic_valid=None,
                functional_adequate=False, decision="discard", mendra_added=None, mendra_removed=None,
                mendra_files=None, confidence=None, explanation_nonempty=None, **kw)


# ── Wilson ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("num, den, expected", [
    (0, 10, [0.0, 0.2775]),
    (10, 10, [0.7225, 1.0]),
    (5, 10, [0.2366, 0.7634]),
    (1, 34, [0.0052, 0.1492]),
])
def test_wilson_matches_known_values(num, den, expected):
    assert wilson(num, den) == pytest.approx(expected, abs=1e-4)


def test_wilson_empty_denominator_is_none():
    assert wilson(0, 0) is None


# ── denominators ────────────────────────────────────────────────────────────


def test_abstention_rate_is_over_cases():
    s = summarize_track([_rec(), _rec(), _abst()])
    assert (s["abstention_rate"]["n"], s["abstention_rate"]["of"]) == (1, 3)


def test_syntactic_validity_excludes_abstentions():
    s = summarize_track([_rec(), _rec(syntactic_valid=False, functional_adequate=False), _abst()])
    assert (s["syntactic_validity"]["n"], s["syntactic_validity"]["of"]) == (1, 2)


def test_functional_adequacy_is_over_all_cases_including_abstentions():
    s = summarize_track([_rec(), _rec(functional_adequate=False), _abst(), _abst()])
    assert (s["functional_adequacy"]["n"], s["functional_adequacy"]["of"]) == (1, 4)


def test_unverifiable_adequacy_stays_in_denominator_and_is_counted():
    s = summarize_track([_rec(), _rec(functional_adequate=None)])
    assert (s["functional_adequacy"]["n"], s["functional_adequacy"]["of"]) == (1, 2)
    assert s["functional_adequacy_unverifiable"] == 1


def test_pipeline_failures_are_separate_from_abstention():
    records = [_abst(), _rec(outcome="context_overflow", syntactic_valid=None, decision="discard"),
               _rec(outcome="timeout", syntactic_valid=None, decision="discard"),
               _rec(outcome="malformed", syntactic_valid=None, decision="discard")]
    s = summarize_track(records)
    assert s["abstention_rate"]["n"] == 1
    assert {k: v["n"] for k, v in s["outcomes"].items()} == {
        "proposed": 0, "abstention": 1, "context_overflow": 1, "timeout": 1, "malformed": 1}
    assert s["outcomes"]["timeout"]["of"] == 4


def test_infrastructure_errors_leave_every_denominator():
    s = summarize_track([_rec(), _rec(id="x", outcome="error", error="workspace not prepared")])
    assert s["cases"] == 1
    assert s["errors"] == [{"id": "x", "error": "workspace not prepared"}]
    assert s["functional_adequacy"]["of"] == 1


def test_destination_is_over_proposed_with_discard_reasons():
    records = [_rec(), _rec(decision="publish_draft"),
               _rec(decision="discard", discard_reason="scope", functional_adequate=False), _abst()]
    d = summarize_track(records)["destination"]
    assert (d["publish"]["n"], d["publish_draft"]["n"], d["discard"]["n"], d["discard"]["of"]) == (1, 1, 1, 3)
    assert d["discard_reasons"] == {"scope": 1, "rule": 0, "compile": 0, "confidence": 0}


def test_cross_table_counts_adequacy_per_destination():
    t = cross_table([_rec(), _rec(functional_adequate=False), _rec(decision="discard", functional_adequate=None)])
    assert t["publish"] == {"adequate": 1, "not_adequate": 1, "unverifiable": 0}
    assert t["discard"] == {"adequate": 0, "not_adequate": 0, "unverifiable": 1}


def test_by_scope_splits_cases():
    s = summarize_by_scope([_rec(), _rec(fix_scope="cross-file"), _abst(fix_scope="cross-file")])
    assert (s["intra-function"]["cases"], s["cross-file"]["cases"], s["inter-function"]["cases"]) == (1, 2, 0)
    assert s["cross-file"]["abstention_rate"]["n"] == 1


def test_time_distribution_and_stages():
    s = summarize_track([_rec(time_to_decision_s=t) for t in (5.0, 100.0, 7.0)])
    assert (s["time_to_decision_s"]["median"], s["time_to_decision_s"]["min"], s["time_to_decision_s"]["max"]) \
        == (7.0, 5.0, 100.0)
    assert s["stage_s"]["llm"]["median"] == 6.0


def test_distribution_empty():
    assert distribution([]) == {"n": 0, "median": None, "min": None, "max": None}


# ── minimality ──────────────────────────────────────────────────────────────


def test_diff_counts_replace_insert_delete():
    old = "a\nb\nc\n"
    assert diff_counts(old, old) == (0, 0)
    assert diff_counts(old, "a\nB\nc\n") == (1, 1)
    assert diff_counts(old, "import os\na\nb\nc\n") == (1, 0)
    assert diff_counts(old, "a\nc\n") == (0, 1)
    assert diff_counts(old, "x\ny\nz\nw\n") == (4, 3)


def test_minimality_ratio():
    assert minimality_ratio(_rec()) == 0.5
    assert minimality_ratio(_rec(ref_added=0, ref_removed=0)) is None
    assert minimality_ratio(_abst()) is None


def test_minimality_aggregate_skips_patches_without_reference():
    m = summarize_track([_rec(), _rec(mendra_added=8, mendra_removed=8), _rec(ref_added=0, ref_removed=0)])["minimality"]
    assert m["patches"] == 2
    assert (m["lines_ratio"]["median"], m["lines_ratio"]["min"], m["lines_ratio"]["max"]) == (1.25, 0.5, 2.0)


@pytest.mark.parametrize("path, is_test", [
    ("tests/test_x.py", True), ("pkg/test/helpers.py", True), ("pkg/test_mod.py", True),
    ("pkg/mod_test.py", True), ("conftest.py", True), ("pkg/contest.py", False), ("pkg/testing_utils.py", False),
])
def test_is_test_path(path, is_test):
    assert is_test_path(path) is is_test


@pytest.mark.parametrize("version, major", [("2.31.0", 2), ("v10.1", 10), ("  3", 3), ("", None), (None, None)])
def test_major_version(version, major):
    assert major_version(version) == major


def test_major_bumps_counted_over_proposed():
    s = summarize_track([_rec(track="sca", major_bump=True), _rec(track="sca", major_bump=False)])
    assert (s["major_bumps"]["n"], s["major_bumps"]["of"]) == (1, 2)
