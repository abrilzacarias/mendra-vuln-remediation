"""Corpus evaluation (backend/eval): corpus validation, reproduction, dependency
pinning and the run_eval wiring — the parts that do not need Semgrep, Trivy or Ollama.
Metric arithmetic lives in test_eval_metrics.py."""

import json
import shlex

import pytest

from app.engines import trivy as trivy_engine
from app.remediation import llm as llm_module
from app.remediation.llm import Patch
from eval import prepare, reproduce, run_eval

# ── corpus validation ───────────────────────────────────────────────────────


_SCA_CASE = {
    "id": "GHSA-9wx4-h78v-vm56 / CVE-2024-35195", "repo_url": "https://example.invalid/r",
    "project_commit": "a" * 40, "package": "requests", "manifest_path": "requirements.txt",
    "vulnerable_version": "2.31.0", "fixed_version": "2.32.0", "baseline_test_cmd": "pytest -q",
}


def _write_corpus(tmp_path, monkeypatch, track, *cases):
    monkeypatch.setattr(prepare, "CORPUS_DIR", tmp_path)
    (tmp_path / f"{track}.jsonl").write_text("\n".join(json.dumps(c) for c in cases) + "\n", encoding="utf-8")


def test_load_cases_accepts_valid_sca_case(tmp_path, monkeypatch):
    _write_corpus(tmp_path, monkeypatch, "sca", _SCA_CASE)
    assert prepare.load_cases("sca")[0]["package"] == "requests"
    assert prepare.advisory_ids(_SCA_CASE["id"]) == {"GHSA-9WX4-H78V-VM56", "CVE-2024-35195"}


@pytest.mark.parametrize("override, message", [
    ({"project_commit": "main"}, "hex commit SHA"),
    ({"id": "requests-bug"}, "CVE, GHSA or PYSEC"),
    ({"manifest_path": "../outside/requirements.txt"}, "relative POSIX path"),
    ({"fixed_version": ""}, "fixed_version"),
])
def test_load_cases_rejects_malformed_case(tmp_path, monkeypatch, override, message):
    _write_corpus(tmp_path, monkeypatch, "sca", {**_SCA_CASE, **override})
    with pytest.raises(ValueError, match=message):
        prepare.load_cases("sca")


def test_load_cases_rejects_duplicate_ids(tmp_path, monkeypatch):
    _write_corpus(tmp_path, monkeypatch, "sca", _SCA_CASE, _SCA_CASE)
    with pytest.raises(ValueError, match="duplicate id"):
        prepare.load_cases("sca")


def test_workspace_dir_never_escapes_workspaces_root():
    ws = prepare.workspace_dir("GHSA-xxxx / ../../etc")
    assert ws.parent == prepare.WORKSPACES_DIR


_SAST_CASE = {
    "id": "CVE-2024-0001", "cwe": "CWE-79", "repo_url": "https://example.invalid/r",
    "vulnerable_commit": "a" * 40, "fixed_commit": "b" * 40,
    "target_unit": {"file_path": "pkg/mod.py", "start_line": 4, "end_line": 9},
    "fix_spans_single_unit": False, "exploit_test_cmd": "python -m pytest -q t.py",
    "baseline_test_cmd": "python -m pytest -q", "install_cmds": ["pip install -e ."],
}


def test_load_cases_accepts_multi_unit_sast_case(tmp_path, monkeypatch):
    _write_corpus(tmp_path, monkeypatch, "sast", _SAST_CASE)
    assert prepare.load_cases("sast")[0]["fix_spans_single_unit"] is False


@pytest.mark.parametrize("override, message", [
    ({"cwe": ["CWE-79"]}, "'cwe'"),
    ({"fix_spans_single_unit": None}, "fix_spans_single_unit"),
    ({"install_cmds": "pip install -e ."}, "install_cmds"),
])
def test_load_cases_rejects_malformed_sast_case(tmp_path, monkeypatch, override, message):
    _write_corpus(tmp_path, monkeypatch, "sast", {**_SAST_CASE, **override})
    with pytest.raises(ValueError, match=message):
        prepare.load_cases("sast")


def test_frame_is_read_from_its_own_file(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "CORPUS_DIR", tmp_path)
    (tmp_path / "frame_sast.jsonl").write_text(json.dumps(_SAST_CASE) + "\n", encoding="utf-8")
    assert [c["id"] for c in prepare.load_cases("sast", frame=True)] == ["CVE-2024-0001"]


# ── reproduction and sampling ───────────────────────────────────────────────


def test_draw_sample_is_seeded_and_only_takes_reproducing_cases():
    frame = [{"id": f"C{i}"} for i in range(10)]
    reproducing = {f"C{i}" for i in range(8)}
    first = reproduce.draw_sample(frame, reproducing, 5, seed=42)
    assert first == reproduce.draw_sample(frame, reproducing, 5, seed=42)
    assert len(first) == 5 and {c["id"] for c in first} <= reproducing
    assert first == sorted(first, key=lambda c: int(c["id"][1:]))


def test_draw_sample_takes_all_reproducing_when_below_target():
    frame = [{"id": "A"}, {"id": "B"}, {"id": "C"}]
    assert reproduce.draw_sample(frame, {"A", "C"}, 50, seed=42) == [{"id": "A"}, {"id": "C"}]


@pytest.mark.parametrize("rcs, reproduces", [
    ({"vulnerable": (1, 0), "fixed": (0, 0)}, True),
    # exit 2 is a collection error: the exploit never ran, so it proves nothing
    ({"vulnerable": (2, 0), "fixed": (0, 0)}, False),
    ({"vulnerable": (1, 1), "fixed": (0, 0)}, False),
    ({"vulnerable": (1, 0), "fixed": (1, 0)}, False),
])
def test_reproduce_sast_requires_red_green_exploit_and_green_baseline(tmp_path, monkeypatch, rcs, reproduces):
    monkeypatch.setattr(prepare, "WORKSPACES_DIR", tmp_path)
    monkeypatch.setattr(reproduce, "prepare_sast", lambda case: None)
    def rc_for(cmd, cwd):
        return rcs[cwd.name][0 if "t.py" in cmd else 1]

    monkeypatch.setattr(reproduce, "run_cmd_rc", lambda cmd, cwd, log: rc_for(cmd, cwd))
    monkeypatch.setattr(reproduce, "_calibrated", lambda cmd, ref, *a: (cmd, [], rc_for(cmd, ref)))
    assert (not reproduce.reproduce_sast(_SAST_CASE)["reasons"]) is reproduces


def test_calibration_deselects_noise_until_green_and_reports_final_status(tmp_path, monkeypatch):
    # Round 1: a collection error hides the rest; round 2: a plain failure; round 3: green.
    outputs = iter([(2, "ERROR tests/test_b.py\n"), (1, "FAILED tests/test_a.py::test_x - E\n"), (0, "")])

    def fake_run(cmd, cwd, log):
        rc, out = next(outputs)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(out, encoding="utf-8")
        return rc

    monkeypatch.setattr(reproduce, "run_cmd_rc", fake_run)
    cmd, noise, rc = reproduce._calibrated("python -m pytest -q", tmp_path / "fixed", tmp_path / "logs", "baseline")
    assert noise == ["tests/test_b.py", "tests/test_a.py::test_x"]
    assert cmd == "python -m pytest -q --ignore=tests/test_b.py --deselect tests/test_a.py::test_x"
    assert rc == 0


def test_failing_tests_reads_ids_from_pytest_short_summary():
    out = ("=== short test summary info ===\n"
           "FAILED tests/test_a.py::test_x - AttributeError: 'Thread...\n"
           "FAILED tests/test_a.py::T::test_y[a b] - AssertionError\n"
           "ERROR tests/test_b.py - ModuleNotFoundError: No module named 'x'\n"
           "1 failed, 2 passed\n")
    ids = reproduce.failing_tests(out)
    assert ids == ["tests/test_a.py::test_x", "tests/test_a.py::T::test_y[a b]", "tests/test_b.py"]
    assert reproduce.without_tests("python -m pytest -q", ids) == (
        "python -m pytest -q --deselect tests/test_a.py::test_x"
        " --deselect 'tests/test_a.py::T::test_y[a b]' --ignore=tests/test_b.py")


def test_without_tests_puts_flags_inside_a_sh_c_script():
    cmd = reproduce.without_tests("sh -c 'pip install -r requirements.txt && python -m pytest -q'",
                                  ["tests/t.py::test_x"])
    argv = shlex.split(cmd)
    assert argv[:2] == ["sh", "-c"] and len(argv) == 3
    assert argv[2].endswith("python -m pytest -q --deselect tests/t.py::test_x")


def test_patched_in_place_restores_original_bytes_on_failure(tmp_path):
    target = tmp_path / "mod.py"
    original = b"def f():\r\n    return 1\r\n\xff\n"
    target.write_bytes(original)
    with pytest.raises(RuntimeError):
        with run_eval._patched_in_place(target, "def f():\n    return 2\n", 1, 2):
            assert "return 2" in target.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError("test run crashed")
    assert target.read_bytes() == original


# ── dependency pinning ──────────────────────────────────────────────────────


def test_set_pinned_version_pins_unpinned_range(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("flask==3.0.0\nrequests>=2.0\n", encoding="utf-8")
    prepare.set_pinned_version(manifest, "requests", "2.31.0")
    assert manifest.read_text(encoding="utf-8") == "flask==3.0.0\nrequests==2.31.0\n"


def test_set_pinned_version_bumps_from_known_version(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.31.0\n", encoding="utf-8")
    prepare.set_pinned_version(manifest, "requests", "2.32.0", current="2.31.0")
    assert manifest.read_text(encoding="utf-8") == "requests==2.32.0\n"


def test_set_pinned_version_does_not_mistake_prefix_for_pin(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.0.1\n", encoding="utf-8")
    prepare.set_pinned_version(manifest, "requests", "2.0", current="2.0.1")
    assert manifest.read_text(encoding="utf-8") == "requests==2.0\n"


# ── run_eval wiring (LLM, Trivy and test commands faked; context, validator,
#    scope check and decision matrix are the production code) ───────────────


_VULN_SRC = (
    "import sqlite3\n"
    "\n"
    "\n"
    "def find_user(conn, name):\n"
    "    q = \"SELECT * FROM users WHERE name = '%s'\" % name\n"
    "    return conn.execute(q).fetchall()\n"
)
_FIXED_UNIT = (
    "def find_user(conn, name):\n"
    "    return conn.execute(\"SELECT * FROM users WHERE name = ?\", (name,)).fetchall()\n"
)
_ORACLE_CASE = {
    "id": "VUL4PY-1", "cwe": "CWE-89", "repo_url": "x", "vulnerable_commit": "a" * 40,
    "fixed_commit": "b" * 40, "target_unit": {"file_path": "db.py", "start_line": 4, "end_line": 6},
    "exploit_test_cmd": "exploit", "baseline_test_cmd": "baseline", "fix_scope": "intra-function",
}


def _sast_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "WORKSPACES_DIR", tmp_path)
    root = prepare.workspace_dir(_ORACLE_CASE["id"])
    for d in ("vulnerable", "fixed"):
        (root / d).mkdir(parents=True)
        (root / d / "db.py").write_text(_VULN_SRC, encoding="utf-8")
    monkeypatch.setattr(run_eval, "_maintainer_diff", lambda repo, case: (1, 2, 1))
    return root


def _vulnerable_in(cwd):
    return any("% name" in p.read_text(encoding="utf-8") for p in cwd.glob("*.py"))


def _fix(confidence, **kw):
    return lambda *a, **k: Patch(can_fix=True, cwe=kw.get("cwe", "CWE-89"), explanation="parametrize",
                                 fixed_code=_FIXED_UNIT, change_summary="parametrize query",
                                 confidence=confidence, residual_risk="none")


@pytest.mark.parametrize("confidence, decision", [(0.9, "publish"), (0.6, "publish_draft"), (0.3, "discard")])
def test_run_sast_oracle_records_every_variable(tmp_path, monkeypatch, confidence, decision):
    root = _sast_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(run_eval, "propose_patch", _fix(confidence))
    monkeypatch.setattr(run_eval, "_run_cmd", lambda cmd, cwd, **_: cmd == "baseline" or not _vulnerable_in(cwd))

    rec = run_eval.run_sast(_ORACLE_CASE, {"exploit": ["t::noisy"]})

    assert rec.outcome == "proposed" and rec.error is None
    assert rec.exploit_fails_before and rec.exploit_passes_after and rec.baseline_green_after
    assert rec.syntactic_valid and rec.scope_ok
    assert rec.rule_cleared is None  # no originating rule in the oracle condition
    assert rec.functional_adequate is True
    assert rec.decision == decision
    assert rec.discard_reason == ("confidence" if decision == "discard" else None)
    assert rec.cwe_match is True and rec.explanation_nonempty is True
    assert (rec.mendra_added, rec.mendra_removed, rec.mendra_files) == (1, 2, 1)
    assert (rec.ref_added, rec.ref_removed, rec.ref_files) == (1, 2, 1)
    assert set(rec.stage_s) == {"context", "llm", "validation", "gates", "decision"}
    assert rec.time_to_decision_s == pytest.approx(sum(rec.stage_s.values()), abs=0.01)
    assert rec.excluded_tests == {"exploit": ["t::noisy"]}
    assert (root / "vulnerable" / "db.py").read_text(encoding="utf-8") == _VULN_SRC


def test_run_sast_decision_sees_baseline_not_exploit(tmp_path, monkeypatch):
    """The exploit test is the adequacy oracle; feeding it to decide() would make
    the destination × adequacy table circular."""
    _sast_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(run_eval, "propose_patch", _fix(0.9))
    # exploit stays red after the patch, baseline stays green
    monkeypatch.setattr(run_eval, "_run_cmd", lambda cmd, cwd, **_: cmd == "baseline")

    rec = run_eval.run_sast(_ORACLE_CASE, {})

    assert rec.decision == "publish"
    assert rec.functional_adequate is False


def test_run_sast_failing_baseline_goes_to_draft(tmp_path, monkeypatch):
    _sast_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(run_eval, "propose_patch", _fix(0.9))
    monkeypatch.setattr(run_eval, "_run_cmd",
                        lambda cmd, cwd, **_: (cmd == "baseline" and _vulnerable_in(cwd)) or
                        (cmd == "exploit" and not _vulnerable_in(cwd)))

    rec = run_eval.run_sast(_ORACLE_CASE, {})

    assert rec.decision == "publish_draft" and rec.weak_signal == "tests"


@pytest.mark.parametrize("patch, outcome", [
    (Patch(can_fix=False, cwe="CWE-89", explanation="needs two files", fixed_code="", change_summary="",
           confidence=0.0, residual_risk="fix spans several modules"), "abstention"),
    (Patch.abstention("Prompt exceeded context window", failure=llm_module.CONTEXT_OVERFLOW), "context_overflow"),
    (Patch.abstention("LLM call failed: timed out", failure=llm_module.TIMEOUT), "timeout"),
    (Patch.abstention("Non-JSON response: x", failure=llm_module.MALFORMED), "malformed"),
])
def test_run_sast_separates_abstention_from_pipeline_failures(tmp_path, monkeypatch, patch, outcome):
    _sast_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(run_eval, "propose_patch", lambda *a, **k: patch)
    monkeypatch.setattr(run_eval, "_run_cmd", lambda cmd, cwd, **_: cmd == "baseline")

    rec = run_eval.run_sast(_ORACLE_CASE, {})

    assert rec.outcome == outcome
    assert rec.decision == "discard" and rec.syntactic_valid is None
    assert rec.functional_adequate is False
    assert rec.cwe_match is (True if outcome == "abstention" else None)


def _fake_trivy(tree):
    if "requests==2.31.0" not in (tree / "requirements.txt").read_text(encoding="utf-8"):
        return {"Results": []}
    return {"Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-35195", "VendorIDs": ["GHSA-9wx4-h78v-vm56"],
        "PkgName": "requests", "InstalledVersion": "2.31.0", "FixedVersion": "2.32.0",
        "Severity": "MEDIUM", "Title": "requests verify=False persists",
    }]}]}


def test_run_sca_bumps_from_real_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "WORKSPACES_DIR", tmp_path)
    project = prepare.workspace_dir(_SCA_CASE["id"]) / "project"
    project.mkdir(parents=True)
    (project / "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n", encoding="utf-8")
    monkeypatch.setattr(trivy_engine, "run_trivy", _fake_trivy)
    monkeypatch.setattr(run_eval, "_run_cmd", lambda cmd, cwd, **_: True)

    rec = run_eval.run_sca(_SCA_CASE, {})

    assert rec.error is None and rec.outcome == "proposed"
    assert rec.syntactic_valid and rec.advisory_cleared and rec.scope_ok and rec.functional_adequate
    assert rec.decision == "publish"
    assert rec.major_bump is False
    assert (rec.mendra_added, rec.mendra_removed) == (rec.ref_added, rec.ref_removed) == (1, 1)
    assert (project / "requirements.txt").read_text(encoding="utf-8").endswith("requests==2.31.0\n")


def test_load_results_keeps_last_record_and_retries_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(run_eval, "OUT_DIR", tmp_path)
    (tmp_path / "sast_results.jsonl").write_text(
        json.dumps({"id": "A", "error": "crashed: boom"}) + "\n"
        + json.dumps({"id": "B", "outcome": "proposed"}) + "\n", encoding="utf-8")
    assert run_eval._done_ids("sast") == {"B"}
    with (tmp_path / "sast_results.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": "A", "outcome": "abstention"}) + "\n")
    assert run_eval._done_ids("sast") == {"A", "B"}
    assert len(run_eval.load_results("sast")) == 2


def test_metadata_refuses_to_append_under_changed_config(tmp_path, monkeypatch):
    monkeypatch.setattr(run_eval, "METADATA_PATH", tmp_path / "run_metadata.json")
    (tmp_path / "run_metadata.json").write_text(json.dumps(
        {"tag": "eval-v1", "frozen_config": {"llm_model": "a", "min_confidence": 0.5}}), encoding="utf-8")
    with pytest.raises(SystemExit, match="min_confidence"):
        run_eval._load_or_create_metadata({"llm_model": "a", "min_confidence": 0.4})


