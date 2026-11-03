"""SCA corpus validation, dependency pinning and the test-command oracles —
the parts of backend/eval that do not need Trivy or a real project."""

import json
import shlex

import pytest

from eval import oracle, prepare

# ── corpus validation ───────────────────────────────────────────────────────


_SCA_CASE = {
    "id": "GHSA-9wx4-h78v-vm56 / CVE-2024-35195", "repo_url": "https://example.invalid/r",
    "project_commit": "a" * 40, "package": "requests", "manifest_path": "requirements.txt",
    "vulnerable_version": "2.31.0", "fixed_version": "2.32.0", "baseline_test_cmd": "pytest -q",
}


def _write_frame(tmp_path, monkeypatch, *cases):
    monkeypatch.setattr(prepare, "CORPUS_DIR", tmp_path)
    (tmp_path / "frame_sca.jsonl").write_text("\n".join(json.dumps(c) for c in cases) + "\n", encoding="utf-8")


def test_load_cases_accepts_valid_case(tmp_path, monkeypatch):
    _write_frame(tmp_path, monkeypatch, _SCA_CASE)
    assert prepare.load_cases(frame=True)[0]["package"] == "requests"
    assert prepare.advisory_ids(_SCA_CASE["id"]) == {"GHSA-9WX4-H78V-VM56", "CVE-2024-35195"}


@pytest.mark.parametrize("override, message", [
    ({"project_commit": "main"}, "hex commit SHA"),
    ({"id": "requests-bug"}, "CVE, GHSA or PYSEC"),
    ({"manifest_path": "../outside/requirements.txt"}, "relative POSIX path"),
    ({"fixed_version": ""}, "fixed_version"),
    ({"install_cmds": "pip install -e ."}, "install_cmds"),
])
def test_load_cases_rejects_malformed_case(tmp_path, monkeypatch, override, message):
    _write_frame(tmp_path, monkeypatch, {**_SCA_CASE, **override})
    with pytest.raises(ValueError, match=message):
        prepare.load_cases(frame=True)


def test_load_cases_rejects_duplicate_ids(tmp_path, monkeypatch):
    _write_frame(tmp_path, monkeypatch, _SCA_CASE, _SCA_CASE)
    with pytest.raises(ValueError, match="duplicate id"):
        prepare.load_cases(frame=True)


def test_sample_is_read_from_its_own_file(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare, "CORPUS_DIR", tmp_path)
    (tmp_path / "v2").mkdir()
    (tmp_path / "v2" / "sca.jsonl").write_text(json.dumps(_SCA_CASE) + "\n", encoding="utf-8")
    assert [c["id"] for c in prepare.load_cases()] == [_SCA_CASE["id"]]


def test_workspace_dir_never_escapes_workspaces_root():
    ws = prepare.workspace_dir("GHSA-xxxx / ../../etc")
    assert ws.parent == prepare.WORKSPACES_DIR


# ── oracles ─────────────────────────────────────────────────────────────────


def test_calibration_deselects_noise_until_green_and_reports_final_status(tmp_path, monkeypatch):
    # Round 1: a collection error hides the rest; round 2: a plain failure; round 3: green.
    outputs = iter([(2, "ERROR tests/test_b.py\n"), (1, "FAILED tests/test_a.py::test_x - E\n"), (0, "")])

    def fake_run(cmd, cwd, log):
        rc, out = next(outputs)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(out, encoding="utf-8")
        return rc

    monkeypatch.setattr(oracle, "run_cmd_rc", fake_run)
    cmd, noise, rc = oracle.calibrated("python -m pytest -q", tmp_path / "project", tmp_path / "logs", "baseline")
    assert noise == ["tests/test_b.py", "tests/test_a.py::test_x"]
    assert cmd == "python -m pytest -q --ignore=tests/test_b.py --deselect tests/test_a.py::test_x"
    assert rc == 0


def test_failing_tests_reads_ids_from_pytest_short_summary():
    out = ("=== short test summary info ===\n"
           "FAILED tests/test_a.py::test_x - AttributeError: 'Thread...\n"
           "FAILED tests/test_a.py::T::test_y[a b] - AssertionError\n"
           "ERROR tests/test_b.py - ModuleNotFoundError: No module named 'x'\n"
           "1 failed, 2 passed\n")
    ids = oracle.failing_tests(out)
    assert ids == ["tests/test_a.py::test_x", "tests/test_a.py::T::test_y[a b]", "tests/test_b.py"]
    assert oracle.without_tests("python -m pytest -q", ids) == (
        "python -m pytest -q --deselect tests/test_a.py::test_x"
        " --deselect 'tests/test_a.py::T::test_y[a b]' --ignore=tests/test_b.py")


def test_without_tests_puts_flags_inside_a_sh_c_script():
    cmd = oracle.without_tests("sh -c 'pip install -r requirements.txt && python -m pytest -q'",
                               ["tests/t.py::test_x"])
    argv = shlex.split(cmd)
    assert argv[:2] == ["sh", "-c"] and len(argv) == 3
    assert argv[2].endswith("python -m pytest -q --deselect tests/t.py::test_x")


def test_patched_in_place_restores_original_bytes_on_failure(tmp_path):
    target = tmp_path / "requirements.txt"
    original = b"flask==3.0.0\r\nrequests==2.31.0\r\n\xff\n"
    target.write_bytes(original)
    with pytest.raises(RuntimeError):
        with oracle.patched_in_place(target, "requests==2.32.0\n", 2, 2):
            assert "2.32.0" in target.read_text(encoding="utf-8", errors="replace")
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
