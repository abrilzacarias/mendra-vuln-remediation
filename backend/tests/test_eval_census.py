"""eval.census: stages run in order and stop at the first failure (a case
that fails one stage is never judged by the next), and selection is a
deterministic, recorded draw."""

import json

import pytest

from eval import census
from eval.prepare import InstallError

SCA_CASE = {"id": "GHSA-aaaa-bbbb-cccc / CVE-2024-1", "repo_url": "u", "project_commit": "a" * 40,
            "package": "pkg", "manifest_path": "requirements.txt", "vulnerable_version": "1.0",
            "fixed_version": "1.1", "baseline_test_cmd": "sh -c 'pip install -r requirements.txt && python -m pytest -q'"}


@pytest.fixture
def sca(tmp_path, monkeypatch):
    project = tmp_path / "ws" / "project"
    project.mkdir(parents=True)
    (project / "requirements.txt").write_text("pkg==1.0\n")
    calls = []
    monkeypatch.setattr(census, "workspace_dir", lambda _id: tmp_path / "ws")
    monkeypatch.setattr(census, "prepare_sca", lambda case: calls.append("prepare"))
    monkeypatch.setattr(census, "set_pinned_version", lambda *a, **k: None)
    state = {"hits": [True, False], "rc": 0}
    monkeypatch.setattr(census, "trivy_hits", lambda d, c: (calls.append("trivy"), state["hits"].pop(0))[1])
    monkeypatch.setattr(census, "run_cmd_rc", lambda cmd, cwd, log=None: (calls.append("install"), state.get("install_rc", 0))[1])
    monkeypatch.setattr(census, "calibrated",
                        lambda cmd, ref, logs, kind: (calls.append("suite"), (cmd, [], state["rc"]))[1])
    return calls, state, tmp_path


def test_sca_passes_all_stages(sca):
    calls, _, tmp = sca
    v = census.census_sca(SCA_CASE, tmp)
    assert v["passed"] and v["stage"] is None
    assert calls == ["prepare", "install", "trivy", "trivy", "suite"]


def test_env_failure_stops_before_any_test(sca, monkeypatch):
    calls, _, tmp = sca
    monkeypatch.setattr(census, "prepare_sca", lambda case: (_ for _ in ()).throw(InstallError("no wheel")))
    v = census.census_sca(SCA_CASE, tmp)
    assert (v["stage"], v["env_error_kind"]) == ("env", "install")
    assert calls == []


def test_oracle_failure_skips_the_suite(sca):
    calls, state, tmp = sca
    state["hits"] = [True, True]
    v = census.census_sca(SCA_CASE, tmp)
    assert v["stage"] == "oracle" and "still reports" in v["cause"]
    assert "suite" not in calls


def test_red_suite_before_the_bump_fails_the_suite_stage(sca):
    _, state, tmp = sca
    state["rc"] = 1
    v = census.census_sca(SCA_CASE, tmp)
    assert v["stage"] == "suite" and v["rc"] == {"baseline_vulnerable": 1}


def test_a_test_path_manifest_never_enters(sca):
    calls, _, tmp = sca
    v = census.census_sca({**SCA_CASE, "manifest_path": "tests/requirements.txt"}, tmp)
    assert v["stage"] == "env" and calls == []


def _write_census(run, verdicts):
    run.mkdir(parents=True)
    (run / "census_sca.jsonl").write_text("".join(json.dumps(v) + "\n" for v in verdicts))


def test_select_draws_a_seeded_sample_and_records_it(tmp_path, monkeypatch):
    frame = [{**SCA_CASE, "id": f"GHSA-{i:04d}-bbbb-cccc"} for i in range(6)]
    monkeypatch.setattr(census, "run_dir", lambda run_id: tmp_path / run_id)
    monkeypatch.setattr(census, "V2_CORPUS_DIR", tmp_path / "v2")
    monkeypatch.setattr(census, "load_cases", lambda frame=False: frames)
    frames = frame
    verdicts = [{"id": c["id"], "passed": i != 0, "stage": None if i else "oracle", "env_spec": {},
                 "baseline_test_cmd": "pytest -calibrated"} for i, c in enumerate(frame)]
    _write_census(tmp_path / "r", verdicts)

    assert census.select("r", "sca", n=3, seed=42) == 0
    first = (tmp_path / "v2" / "sca.jsonl").read_text()
    sel = json.loads((tmp_path / "r" / "selection_sca.json").read_text())
    assert sel["passed"] == 5 and sel["drawn"] and len(sel["incorporated"]) == 3
    assert frame[0]["id"] not in sel["incorporated"]
    assert all(json.loads(line)["baseline_test_cmd"] == "pytest -calibrated" for line in first.splitlines())

    census.select("r", "sca", n=3, seed=42)
    assert (tmp_path / "v2" / "sca.jsonl").read_text() == first


def test_select_refuses_an_incomplete_census(tmp_path, monkeypatch):
    monkeypatch.setattr(census, "run_dir", lambda run_id: tmp_path / run_id)
    monkeypatch.setattr(census, "load_cases", lambda frame=False: [SCA_CASE])
    _write_census(tmp_path / "r", [])
    assert census.select("r", "sca", n=30, seed=42) == 2


def test_uninstallable_test_requirements_are_an_environment_failure(sca):
    calls, state, tmp = sca
    state["install_rc"] = 1
    v = census.census_sca(SCA_CASE, tmp)
    assert (v["stage"], v["env_error_kind"]) == ("env", "install")
    assert "trivy" not in calls and "suite" not in calls


@pytest.mark.parametrize("cmd, expected", [
    ("sh -c 'pip install -r requirements.txt && python -m pytest -q'", "sh -c 'pip install -r requirements.txt'"),
    ("sh -c 'pip install -r a.txt && pip install --no-deps -e . && python -m pytest'",
     "sh -c 'pip install -r a.txt && pip install --no-deps -e .'"),
    ("sh -c 'python -m pytest -q'", None),
    ("python -m pytest -q", None),
])
def test_test_install_cmd_takes_the_leading_installs(cmd, expected):
    assert census.test_install_cmd(cmd) == expected
