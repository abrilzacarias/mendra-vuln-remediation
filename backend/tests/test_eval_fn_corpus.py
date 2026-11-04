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
