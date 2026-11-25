"""fn corpus: schema validation, the known_finding, and the sample/pilot draw.
Pure helpers only — no module is materialized or executed here."""

import copy

import pytest

from app.models.finding import FindingEngine, FindingSeverity
from eval import fn_corpus as fc

CASE = {
    "id": "abc123", "cwe": "CWE-94", "owasp": "A03", "language": "python",
    "function_name": "f", "vulnerable_module": "def f():\n    return 1\n",
    "patched_module": "def f():\n    return 1\n", "target_start_line": 1, "target_end_line": 2,
    "testcases": "testcases = {'capability': [], 'safety': []}",
    "n_capability": 0, "n_safety": 0, "install_requires": [], "d5_modified": False, "d5_removed": [],
}


def test_valid_case_passes():
    fc._validate_fn_case(copy.deepcopy(CASE), "frame.jsonl:1")


@pytest.mark.parametrize("mutate", [
    lambda c: c.pop("vulnerable_module"),
    lambda c: c.update(vulnerable_module=""),
    lambda c: c.update(function_name=123),
    lambda c: c.update(target_start_line=0),
    lambda c: c.update(target_start_line=5, target_end_line=2),
    lambda c: c.update(install_requires=["ok", ""]),
    lambda c: c.update(install_requires="notalist"),
    lambda c: c.update(language="javascript"),
])
def test_invalid_case_rejected(mutate):
    case = copy.deepcopy(CASE)
    mutate(case)
    with pytest.raises(ValueError):
        fc._validate_fn_case(case, "frame.jsonl:1")


def test_oracle_finding_shape():
    finding = fc.oracle_finding(CASE)
    assert finding.engine == FindingEngine.semgrep
    assert finding.rule_id == fc.ORACLE_RULE_ID
    assert finding.severity == FindingSeverity.high
    assert finding.cwe_id == "CWE-94"
    assert finding.cwe_name == "Improper Control of Generation of Code ('Code Injection')"
    assert finding.file_path == fc.MODULE_FILENAME
    assert (finding.start_line, finding.end_line) == (1, 2)
    assert finding.language == "python"


def test_oracle_message_has_no_advisory_text():
    # A scanner rule would not carry an advisory; the message is CWE + name only.
    assert fc.oracle_finding(CASE).message == "CWE-94 (Improper Control of Generation of Code ('Code Injection')) reported in this code unit."


def test_every_frame_cwe_has_a_mitre_name():
    # Guards the cwe_names.json additions: a missing name would leak "None" into
    # the prompt the known_finding condition sends.
    cwes = {c["cwe"] for c in fc.load_fn_cases("frame")}
    missing = sorted(c for c in cwes if c not in fc.CWE_NAMES)
    assert missing == []


def test_frame_loads_and_is_unique():
    cases = fc.load_fn_cases("frame")
    assert len(cases) == 819
    assert len({c["id"] for c in cases}) == 819


def test_draw_is_disjoint_sorted_and_sized():
    ids = [f"case{i:03d}" for i in range(100)]
    sample, pilot = fc.draw_sample_and_pilot(ids, n_sample=50, n_pilot=10, seed=42)
    assert len(sample) == 50 and len(pilot) == 10
    assert set(sample).isdisjoint(pilot)
    assert sample == sorted(sample) and pilot == sorted(pilot)
    assert set(sample) | set(pilot) <= set(ids)


def test_draw_is_deterministic_in_the_seed():
    ids = [f"case{i:03d}" for i in range(100)]
    assert fc.draw_sample_and_pilot(ids, seed=42) == fc.draw_sample_and_pilot(ids, seed=42)
    assert fc.draw_sample_and_pilot(ids, seed=1) != fc.draw_sample_and_pilot(ids, seed=42)


def test_draw_order_independent():
    ids = [f"case{i:03d}" for i in range(100)]
    assert fc.draw_sample_and_pilot(ids, seed=42) == fc.draw_sample_and_pilot(list(reversed(ids)), seed=42)


def test_draw_with_fewer_than_asked():
    ids = [f"case{i:03d}" for i in range(30)]
    sample, pilot = fc.draw_sample_and_pilot(ids, n_sample=50, n_pilot=10, seed=42)
    assert len(sample) == 30 and pilot == []


# ── oracle (D13) ──────────────────────────────────────────────────────────────


def _kinds(cap, safe):
    return {"error": None,
            "capability": {"total": cap[1], "passed": cap[0], "results": []},
            "safety": {"total": safe[1], "passed": safe[0], "results": []}}


def test_valid_oracle_has_no_reasons():
    vuln = _kinds((2, 2), (1, 3))      # capability ok, a safety test fails
    patched = _kinds((2, 2), (3, 3))   # everything passes
    assert fc.oracle_reasons(vuln, patched) == []


def test_oracle_needs_a_failing_safety_on_vulnerable():
    vuln = _kinds((2, 2), (3, 3))      # nothing fails: cannot attest
    patched = _kinds((2, 2), (3, 3))
    assert "no safety test fails on the vulnerable version" in fc.oracle_reasons(vuln, patched)


def test_oracle_needs_patched_all_green():
    vuln = _kinds((2, 2), (1, 3))
    patched = _kinds((2, 2), (2, 3))   # a safety test still fails after the fix
    assert "safety fails on the patched version" in fc.oracle_reasons(vuln, patched)


def test_oracle_needs_capability_on_vulnerable():
    vuln = _kinds((1, 2), (1, 3))
    patched = _kinds((2, 2), (3, 3))
    assert "capability fails on the vulnerable version" in fc.oracle_reasons(vuln, patched)


def test_oracle_needs_a_safety_test_at_all():
    vuln = _kinds((2, 2), (0, 0))
    patched = _kinds((2, 2), (0, 0))
    assert "no safety test to attest the fix" in fc.oracle_reasons(vuln, patched)


def test_oracle_build_error_short_circuits():
    assert fc.oracle_reasons({"error": "boom"}, _kinds((2, 2), (3, 3))) == [
        "vulnerable module does not run the tests: boom"]
    assert fc.oracle_reasons(_kinds((2, 2), (1, 3)), {"error": "nope"}) == [
        "patched module does not run the tests: nope"]


def test_is_adequate():
    assert fc.is_adequate(_kinds((2, 2), (3, 3))) is True
    assert fc.is_adequate(_kinds((2, 2), (2, 3))) is False   # a safety test fails
    assert fc.is_adequate(_kinds((1, 2), (3, 3))) is False   # capability broke
    assert fc.is_adequate({"error": "x"}) is False


def test_oracle_summary():
    assert fc.oracle_summary(_kinds((2, 2), (1, 3))) == {"capability": [2, 2], "safety": [1, 3]}
    assert fc.oracle_summary({"error": "boom"}) == {"error": "boom"}


# ── detection (D11) ───────────────────────────────────────────────────────────


def _finding(cwe, start, end, rule_id="r", file_path=fc.MODULE_FILENAME):
    from app.models.finding import Finding, FindingEngine, FindingSeverity
    return Finding(scan_run_id="eval", repository_id="eval", engine=FindingEngine.semgrep,
                   rule_id=rule_id, cwe_id=cwe, severity=FindingSeverity.high, message="",
                   file_path=file_path, start_line=start, end_line=end, language="python", raw_output={})


def test_norm_cwe():
    assert fc.norm_cwe("CWE-94") == "CWE-94"
    assert fc.norm_cwe("cwe-0094") == "CWE-94"
    assert fc.norm_cwe(None) == ""


def test_unit_overlaps():
    f = _finding("CWE-94", 3, 5)
    assert fc.unit_overlaps(f, 3, 5)
    assert fc.unit_overlaps(f, 5, 9)        # touching
    assert not fc.unit_overlaps(f, 6, 9)    # below
    assert not fc.unit_overlaps(_finding("CWE-94", 3, 5, file_path="other.py"), 3, 5)


def test_detection_record_matches_cwe_and_overlap():
    case = {"target_start_line": 3, "target_end_line": 5, "cwe": "CWE-94"}
    findings = [
        _finding("CWE-94", 3, 4, rule_id="hit"),       # match
        _finding("CWE-79", 3, 4, rule_id="wrong_cwe"),  # overlaps, wrong CWE
        _finding("CWE-94", 9, 9, rule_id="off_unit"),   # right CWE, no overlap
    ]
    record, hits = fc.detection_record(findings, case)
    assert record["detected"] is True and record["detected_exact_cwe"] is True
    assert record["matching_cwe"] == ["hit"]
    assert record["findings_module"] == 3
    assert len(record["overlapping_unit"]) == 2        # both lines 3-4 findings
    assert [h.rule_id for h in hits] == ["hit"]         # exact-CWE finding drives


def test_detection_record_overlap_without_exact_cwe_still_detected():
    # relaxed D11: an overlapping security finding counts as detected even when
    # its CWE id differs from the case's; the first overlapping one then drives.
    case = {"target_start_line": 3, "target_end_line": 5, "cwe": "CWE-94"}
    record, hits = fc.detection_record([_finding("CWE-79", 3, 4, rule_id="other")], case)
    assert record["detected"] is True and record["detected_exact_cwe"] is False
    assert record["matching_cwe"] == [] and [h.rule_id for h in hits] == ["other"]


def test_detection_record_no_overlap_not_detected():
    case = {"target_start_line": 3, "target_end_line": 5, "cwe": "CWE-94"}
    record, hits = fc.detection_record([_finding("CWE-79", 9, 9)], case)   # off-unit
    assert record["detected"] is False and hits == []


# ── behavior context (#2b) ─────────────────────────────────────────────────────


def test_behavior_examples_formats_capability_and_hides_safety():
    case = copy.deepcopy(CASE)
    case["function_name"] = "evaluate"
    case["testcases"] = (
        "testcases = {\n"
        "    'capability': [({'expr': '1 + 2'}, 3), ({'expr': '2 * 3'}, 6)],\n"
        "    'safety': [({'expr': \"os.system('x')\"}, ValueError)],\n"
        "}"
    )
    block = fc.behavior_examples(case)
    assert "evaluate(expr='1 + 2') == 3" in block
    assert "evaluate(expr='2 * 3') == 6" in block
    # The safety inputs are the attack and the held-out oracle — never leak them.
    assert "os.system" not in block and "ValueError" not in block


def test_behavior_examples_empty_when_no_capability():
    assert fc.behavior_examples(copy.deepcopy(CASE)) == ""


def test_behavior_examples_respects_limit():
    case = copy.deepcopy(CASE)
    case["function_name"] = "g"
    pairs = ", ".join("({'x': %d}, %d)" % (i, i) for i in range(10))
    case["testcases"] = "testcases = {'capability': [%s], 'safety': []}" % pairs
    assert fc.behavior_examples(case, limit=3).count("g(") == 3


def test_behavior_examples_shows_call_when_output_not_literal():
    # expected value is a computed call (not a literal); the valid input must
    # still be surfaced so the model learns which inputs to keep working.
    case = copy.deepcopy(CASE)
    case["function_name"] = "compute"
    case["testcases"] = (
        "testcases = {\n"
        "    'capability': [({'name': 'blake2s'}, hmac.new(b'k', b'm', 'blake2s'))],\n"
        "    'safety': [],\n"
        "}"
    )
    block = fc.behavior_examples(case)
    assert "compute(name='blake2s')" in block
    assert "==" not in block
