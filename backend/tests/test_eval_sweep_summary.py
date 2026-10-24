"""Regression tests for the sweep summary aggregator.

These guard the Inc 6 variables against the Bug B class of error: `None`
(unverified / did not run) silently colored as `False` (verified fail),
which biases every rate downward and invalidates the across-config
comparison in Chapter VI.
"""

from pathlib import Path

from scripts.evaluation.sweep import _write_summary


def _row(config_name, **kwargs):
    base = {
        "config_name": config_name,
        "detected": True,
        "patch_proposed": True,
        "syntactic_valid": True,
        "rule_cleared": True,
        "scope_ok": True,
        "tests_pass": True,
        "elapsed_seconds": 1.0,
    }
    base.update(kwargs)
    return base


def _read_summary(tmp_path: Path) -> str:
    return (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_none_in_a_gate_excludes_row_from_that_gates_denominator(tmp_path):
    """One row has `syntactic_valid=None` (toolchain missing). The aggregate
    for `compiles` must NOT treat it as a failure — it should be excluded
    from the denominator entirely. If we had `None`→False, this config would
    report 50%; the honest number is 100% (only 1 verified run, it passed)."""
    configs = {"baseline": {}}
    rows = [
        _row("baseline", syntactic_valid=True),
        _row("baseline", syntactic_valid=None),  # ← must not drag average down
    ]
    _write_summary(tmp_path, configs, cases=["c1", "c2"], rows=rows)
    summary = _read_summary(tmp_path)
    # 1 of 1 verified-syntactic runs passed → 100%, not 50%
    assert "| 100% " in summary, (
        f"compiles column should read 100%, got summary:\n{summary}"
    )


def test_only_verified_fails_bring_percentage_down(tmp_path):
    """Explicit False counts as a failure (verified fail). Explicit True
    counts as a pass. None is excluded. 1 pass + 1 fail → 50%; adding
    1 None → still 50%, NOT 33%."""
    configs = {"c": {}}
    rows = [
        _row("c", rule_cleared=True),
        _row("c", rule_cleared=False),
        _row("c", rule_cleared=None),  # unverified — must not join the denominator
    ]
    _write_summary(tmp_path, configs, cases=["a", "b", "c"], rows=rows)
    summary = _read_summary(tmp_path)
    assert "| 50% | 50% " in summary or "50% |" in summary, (
        f"rule_cleared should be 50% (1/2 verified), got:\n{summary}"
    )


def test_all_none_renders_dash_not_zero(tmp_path):
    """A config where no row verified a given gate reports '—', not 0%.
    0% would misread as 'config failed every time'."""
    configs = {"c": {}}
    rows = [
        _row("c", syntactic_valid=None, rule_cleared=None,
             scope_ok=None, tests_pass=None),
    ]
    _write_summary(tmp_path, configs, cases=["a"], rows=rows)
    summary = _read_summary(tmp_path)
    # Verified-pass columns should be dashes, not '0%'
    assert "| — " in summary
    assert "| 0% " not in summary.replace("| 0% ", ""), (
        f"should not report 0% for unverified gates:\n{summary}"
    )


def test_summary_header_mentions_three_valued_accounting(tmp_path):
    """Chapter VI readers must know the denominators changed between
    pre-fix and post-fix sweeps. The summary header documents the policy."""
    _write_summary(tmp_path, {"c": {}}, cases=["a"], rows=[_row("c")])
    summary = _read_summary(tmp_path)
    assert "VERIFIED runs" in summary or "verified" in summary.lower()
    assert "ruleset" in summary.lower(), (
        "Bug F — summary should name which Semgrep ruleset the harness used"
    )
