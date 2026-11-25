"""eval.evaluate (SCA): one outcome per case, gates recorded per condition,
adequacy as an oracle outside the decision, and the suite counterfactual."""

import json

import pytest

from app.remediation.regression import RegressionResult
from eval import evaluate

CASE = {"id": "GHSA-aaaa-bbbb-cccc / CVE-2024-1234", "repo_url": "u", "project_commit": "a" * 40,
        "package": "requests", "manifest_path": "requirements.txt", "vulnerable_version": "2.31.0",
        "fixed_version": "2.32.4", "baseline_test_cmd": "pytest"}
CENSUS = {"rc": {"baseline_vulnerable": 0}}


def _vuln(target="requirements.txt", vid="CVE-2024-1234", severity="HIGH"):
    return {"VulnerabilityID": vid, "PkgName": "requests", "InstalledVersion": "2.31.0",
            "FixedVersion": "2.32.4", "_target": target, "Severity": severity}


@pytest.fixture
def world(tmp_path, monkeypatch):
    project = tmp_path / "ws" / "project"
    project.mkdir(parents=True)
    (project / "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n")
    state = {"before": [_vuln()], "after": [], "suite_rc": 0, "rule_cleared": True}
    def run_trivy(tree):
        return {"bumped": "2.31.0" not in (tree / "requirements.txt").read_text()}

    monkeypatch.setattr(evaluate, "run_dir", lambda run_id: tmp_path / "runs" / run_id)
    monkeypatch.setattr(evaluate, "workspace_dir", lambda _id: tmp_path / "ws")
    monkeypatch.setattr(evaluate, "prepare_sca", lambda case: None)
    monkeypatch.setattr(evaluate.trivy_engine, "run_trivy", run_trivy)
    monkeypatch.setattr(evaluate.trivy_engine, "iter_vulnerabilities",
                        lambda raw: state["after"] if raw["bumped"] else state["before"])
    monkeypatch.setattr(evaluate, "run_cmd_rc", lambda cmd, cwd, log=None, exempt=(): state["suite_rc"])
    monkeypatch.setattr(evaluate, "check_regression", lambda *a, **k: RegressionResult(
        rule_cleared=state["rule_cleared"], diff_in_scope=True))
    return state


def test_production_adequate_bump(world):
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert (r["outcome"], r["outcome_label"]) == (5, "adequate")
    assert r["detected"] is True
    assert r["gates_applied"] == ["GATE-01", "VAL-01", "GATE-02 rule re-run", "GATE-02 scope", "RF-VAL-02"]
    assert r["decision"]["decision"] == "publish"
    assert r["minimality"] == {"added": 1, "removed": 1, "files": 1}
    assert r["suite_after"]["ok"] and r["advisory_after"]["cleared"]


def test_a_bump_that_breaks_the_suite_is_not_adequate_and_the_counterfactual_shows_it(world):
    world["suite_rc"] = 1
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert r["outcome"] == 4 and "suite after the bump exited 1" in r["outcome_cause"]
    assert r["decision"]["decision"] == "publish"                    # production never runs the suite
    assert r["decision_with_suite"]["decision"] != "publish"         # what it would have done


def test_known_finding_skips_gate01_and_the_rule_rerun(world):
    r = evaluate.evaluate_sca(CASE, "known_finding", "r", CENSUS)
    assert r["gates_applied"] == ["VAL-01", "GATE-02 scope", "RF-VAL-02"]
    assert r["regression"]["rule_cleared"] is None
    assert r["finding"]["start_line"] == 2 and r["finding"]["fixed_version"] == "2.32.4"
    assert r["outcome"] == 5


def test_not_detected_is_a_pre_model_discard(world):
    world["before"] = [_vuln(target="tests/requirements.txt")]
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert (r["outcome"], r["detected"]) == (1, False)
    assert r["advisory_in_test_paths"] == ["tests/requirements.txt"]
    assert r["decision"]["decision"] == "discard"


def test_gate01_filters_low_severity(world):
    world["before"] = [_vuln(severity="LOW")]
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert r["outcome"] == 1 and r["outcome_cause"].startswith("gate01")


def test_bumper_abstention_is_outcome_2(world):
    world["before"] = [{**_vuln(), "FixedVersion": ""}]
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert (r["outcome"], r["patch"]["can_fix"]) == (2, False)


def test_infrastructure_failures_are_retried_then_outcome_1(monkeypatch):
    calls = []

    def boom(*a):
        calls.append(1)
        raise OSError("docker hiccup")

    monkeypatch.setattr(evaluate, "evaluate_sca", boom)
    r = evaluate._evaluate_with_retries(CASE, "production", "r", CENSUS)
    assert len(calls) == evaluate.INFRA_ATTEMPTS
    assert r["outcome"] == 1 and r["outcome_cause"].startswith("infrastructure")


def test_three_records_per_condition_marked_deterministic(world, tmp_path, monkeypatch):
    run = tmp_path / "runs" / "r"
    run.mkdir(parents=True)
    (run / "manifest.json").write_text("{}")
    monkeypatch.setattr(evaluate, "load_census", lambda run_id, track: {CASE["id"]: CENSUS})
    monkeypatch.setattr(evaluate, "load_cases", lambda: [CASE])
    assert evaluate.run("r", "sca", None) == 0
    records = [json.loads(line) for line in (run / "records_sca.jsonl").read_text().splitlines()]
    assert [(r["condition"], r["rep"], r["replicated_from"]) for r in records] == [
        ("production", 1, None), ("production", 2, "r1"), ("production", 3, "r1"),
        ("known_finding", 1, None), ("known_finding", 2, "r1"), ("known_finding", 3, "r1")]
    assert all(r["deterministic"] for r in records)
    # resumed: nothing new is written
    (run / "claims").rename(run / "claims_old")
    evaluate.run("r", "sca", None)
    assert len((run / "records_sca.jsonl").read_text().splitlines()) == 6


def test_recorded_paths_are_relative_to_the_run(world):
    r = evaluate.evaluate_sca(CASE, "production", "r", CENSUS)
    assert r["suite_after"]["log"] == "oracle/GHSA-aaaa-bbbb-cccc_CVE-2024-1234/production/r1/suite_after.log"
    assert r["patch"]["fixed_code"] == "artifacts/GHSA-aaaa-bbbb-cccc_CVE-2024-1234/production/r1/fixed_code.txt"
