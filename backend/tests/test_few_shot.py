"""Tests for the shared few-shot example library (app/remediation/few_shot.py)."""

from app.remediation.few_shot import MAX_FEW_SHOT, few_shot_block


def test_zero_returns_empty_string():
    assert few_shot_block(0) == ""
    assert few_shot_block(-1) == ""


def test_one_example_is_sql_injection():
    block = few_shot_block(1)
    assert "CWE-89" in block
    assert "---" not in block  # single example has no separators


def test_three_examples_are_separated():
    block = few_shot_block(3)
    assert "CWE-89" in block
    assert "CWE-22" in block
    assert "CWE-798" in block
    assert block.count("---") == 2  # three examples → two separators


def test_more_than_available_is_clamped():
    big = few_shot_block(MAX_FEW_SHOT + 10)
    exact = few_shot_block(MAX_FEW_SHOT)
    assert big == exact
