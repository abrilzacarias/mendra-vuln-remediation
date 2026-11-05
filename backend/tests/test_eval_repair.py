"""eval._maybe_repair — the RF-VAL-01 deterministic+runtime repair retry, and
_surrounding_module. Pure, mocked: no container, no model, no real validation.
Guards that only compile/scope/crash/capability feedback reaches the model and
the safety oracle never does."""

from pathlib import Path

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.llm import Patch
from eval import evaluate as ev

CASE = {"function_name": "f", "testcases": "testcases = {'capability': [], 'safety': []}"}


class _Unit:
    start_line = 1
    end_line = 3


def _finding():
    return Finding(scan_run_id="e", repository_id="e", engine=FindingEngine.semgrep, rule_id="r",
                   cwe_id="CWE-94", severity=FindingSeverity.high, message="", file_path="module.py",
                   start_line=1, end_line=3, language="python", raw_output={})


def _patch(can_fix=True, code="def f():\n    return 1\n"):
    return Patch(can_fix=can_fix, cwe="CWE-94", explanation="", fixed_code=code,
                 change_summary="", confidence=0.9, residual_risk="")


def _validation(compiles, error=None):
    return type("V", (), {"compiles": compiles, "error": error})()


def _tests(cap=(1, 1), safety=(1, 1), cap_results=None, error=None):
    return {"error": error, "capability": {"passed": cap[0], "total": cap[1], "results": cap_results or []},
            "safety": {"passed": safety[0], "total": safety[1], "results": []}}


def _repair(finding=None, bc="", sc="", patch=None, case=None, python="py"):
    return ev._maybe_repair(finding or _finding(), "u", bc, sc, patch or _patch(),
                            "orig", _Unit(), Path("x"), case or CASE, python, "t")


def _mock_clean(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(True))
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "_diff_in_scope", lambda *a, **k: (True, []))


def test_no_repair_on_abstention():
    assert _repair(patch=_patch(can_fix=False, code="")) is None


def test_no_repair_when_compiles_in_scope_and_tests_pass(monkeypatch):
    _mock_clean(monkeypatch)
    monkeypatch.setattr(ev, "run_module_tests", lambda *a, **k: _tests(cap=(2, 2)))
    assert _repair() is None


def test_retries_on_compile_failure_without_leaking_safety(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(False, "'(' was never closed"))
    captured = {}
    monkeypatch.setattr(ev, "propose_patch",
                        lambda finding, unit, **kw: (captured.update(kw), _patch(code="def f():\n    return 2\n"))[1])
    out = _repair(bc="BEHAVIOR")
    assert out is not None and out.fixed_code.endswith("return 2\n")
    assert "'(' was never closed" in captured["repair_feedback"]
    assert "safety" not in captured["repair_feedback"].lower()
    assert captured["behavior_context"] == "BEHAVIOR"


def test_retries_on_runtime_crash_with_the_exception(monkeypatch):
    _mock_clean(monkeypatch)
    crash = [{"index": 0, "passed": False, "reason": "raised NameError: name 'ipaddress' is not defined"}]
    monkeypatch.setattr(ev, "run_module_tests", lambda *a, **k: _tests(cap=(0, 1), cap_results=crash))
    captured = {}
    monkeypatch.setattr(ev, "propose_patch",
                        lambda finding, unit, **kw: (captured.update(kw), _patch())[1])
    out = _repair()
    assert out is not None
    assert "ipaddress" in captured["repair_feedback"]
    assert "safety" not in captured["repair_feedback"].lower()


def test_safety_only_failure_does_not_trigger_repair(monkeypatch):
    # capability all-pass, safety failing: the loop must NOT fire (safety is held
    # out — it can neither repair on it nor leak it to the model).
    _mock_clean(monkeypatch)
    monkeypatch.setattr(ev, "run_module_tests", lambda *a, **k: _tests(cap=(2, 2), safety=(0, 4)))
    called = {"n": 0}
    monkeypatch.setattr(ev, "propose_patch", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    assert _repair() is None and called["n"] == 0


def test_retry_abstention_yields_none(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(False, "boom"))
    monkeypatch.setattr(ev, "propose_patch", lambda *a, **k: _patch(can_fix=False, code=""))
    assert _repair() is None


def test_out_of_scope_triggers_repair(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(True))
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "_diff_in_scope", lambda *a, **k: (False, ["module.py:40"]))
    captured = {}
    monkeypatch.setattr(ev, "propose_patch",
                        lambda finding, unit, **kw: (captured.update(kw), _patch())[1])
    out = _repair()
    assert out is not None and "out-of-scope" in captured["repair_feedback"]


def test_surrounding_module_excludes_the_unit():
    original = "A = 1\nB = 2\ndef f():\n    return A + B\nC = 3\n"

    class U:
        start_line = 3
        end_line = 4

    sur = ev._surrounding_module(original, U())
    assert "A = 1" in sur and "B = 2" in sur and "C = 3" in sur
    assert "def f" not in sur and "return A + B" not in sur


def test_surrounding_module_drops_imports_keeps_definitions():
    original = "import os\nfrom x import y\nALLOWED = {1, 2}\ndef f():\n    return 1\n"

    class U:
        start_line = 4
        end_line = 5

    sur = ev._surrounding_module(original, U())
    assert "ALLOWED = {1, 2}" in sur
    assert "import os" not in sur and "from x import y" not in sur and "def f" not in sur


def test_candidate_score_ranks_real_compiling_capability_first(monkeypatch):
    monkeypatch.setattr(ev, "_static_defect", lambda *a, **k: None)
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "run_module_tests", lambda *a, **k: _tests(cap=(1, 2)))
    assert ev._candidate_score(_finding(), _patch(), "orig", _Unit(), Path("x"), CASE, "py") == (1, 1, 0.5, 0.9)
    assert ev._candidate_score(_finding(), _patch(can_fix=False, code=""),
                               "orig", _Unit(), Path("x"), CASE, "py") == (0, 0, 0.0, 0.0)


def test_best_of_n_picks_highest_capability(monkeypatch):
    monkeypatch.setattr(ev, "_static_defect", lambda *a, **k: None)
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "_ensure_stdlib_imports", lambda c: c)
    codes = iter(["c0", "c1", "c2", "c3", "c4"])
    monkeypatch.setattr(ev, "propose_patch", lambda finding, unit, **kw: _patch(code=next(codes)))
    caps = iter([(0, 2), (2, 2), (1, 2), (0, 2), (1, 2)])  # 2nd candidate preserves all capability
    monkeypatch.setattr(ev, "run_module_tests", lambda *a, **k: _tests(cap=next(caps)))
    out = ev._best_of_n(_finding(), "u", "", "", "orig", _Unit(), Path("x"), CASE, "py", "t")
    assert out.fixed_code == "c1"


def test_surrounding_module_empty_when_only_imports():
    original = "import os\nimport hmac\ndef f():\n    return 1\n"

    class U:
        start_line = 3
        end_line = 4

    assert ev._surrounding_module(original, U()) == ""


def test_ensure_stdlib_imports_adds_used_but_missing_root():
    out = ev._ensure_stdlib_imports("def f(h):\n    return ipaddress.ip_address(h)\n")
    assert out.startswith("import ipaddress\n") and "return ipaddress.ip_address(h)" in out


def test_ensure_stdlib_imports_noop_when_already_imported():
    code = "import ipaddress\ndef f(h):\n    return ipaddress.ip_address(h)\n"
    assert ev._ensure_stdlib_imports(code) == code


def test_ensure_stdlib_imports_ignores_bare_names_and_third_party():
    # urlparse is a bare name (already imported elsewhere), requests is third-party
    code = "def f(u):\n    return urlparse(requests.get(u))\n"
    assert ev._ensure_stdlib_imports(code) == code
