"""Metric primitives (eval.metrics)."""

import pytest

from eval.metrics import diff_counts, is_test_path, proportion, wilson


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


def test_proportion_of_nothing_has_no_rate():
    assert proportion(0, 0) == {"n": 0, "of": 0, "rate": None, "ci95": None}


def test_diff_counts_replace_insert_delete():
    old = "a\nb\nc\n"
    assert diff_counts(old, old) == (0, 0)
    assert diff_counts(old, "a\nB\nc\n") == (1, 1)
    assert diff_counts(old, "import os\na\nb\nc\n") == (1, 0)
    assert diff_counts(old, "a\nc\n") == (0, 1)
    assert diff_counts(old, "x\ny\nz\nw\n") == (4, 3)


@pytest.mark.parametrize("path, is_test", [
    ("tests/test_x.py", True), ("pkg/test/helpers.py", True), ("pkg/test_mod.py", True),
    ("pkg/mod_test.py", True), ("conftest.py", True), ("pkg/contest.py", False), ("pkg/testing_utils.py", False),
])
def test_is_test_path(path, is_test):
    assert is_test_path(path) is is_test
