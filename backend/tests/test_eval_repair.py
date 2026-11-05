"""eval._maybe_repair — the RF-VAL-01 deterministic repair retry. Pure, mocked:
no container, no model, no real validation. Guards that only compile/scope
feedback reaches the model and the safety oracle never does."""

from pathlib import Path

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.llm import Patch
from eval import evaluate as ev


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


def test_no_repair_on_abstention():
    assert ev._maybe_repair(_finding(), "u", "", "", _patch(can_fix=False, code=""),
                            "orig", _Unit(), Path("x"), "t") is None


def test_no_repair_when_compiles_and_in_scope(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(True))
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "_diff_in_scope", lambda *a, **k: (True, []))
    assert ev._maybe_repair(_finding(), "u", "", "", _patch(), "orig", _Unit(), Path("x"), "t") is None


def test_retries_on_compile_failure_without_leaking_safety(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(False, "'(' was never closed"))
    captured = {}

    def fake_propose(finding, unit, **kw):
        captured.update(kw)
        return _patch(code="def f():\n    return 2\n")

    monkeypatch.setattr(ev, "propose_patch", fake_propose)
    out = ev._maybe_repair(_finding(), "u", "BEHAVIOR", "", _patch(), "orig", _Unit(), Path("x"), "t")
    assert out is not None and out.fixed_code.endswith("return 2\n")
    assert "'(' was never closed" in captured["repair_feedback"]
    assert "safety" not in captured["repair_feedback"].lower()
    assert captured["behavior_context"] == "BEHAVIOR"


def test_retry_abstention_yields_none(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(False, "boom"))
    monkeypatch.setattr(ev, "propose_patch", lambda *a, **k: _patch(can_fix=False, code=""))
    assert ev._maybe_repair(_finding(), "u", "", "", _patch(), "orig", _Unit(), Path("x"), "t") is None


def test_out_of_scope_triggers_repair(monkeypatch):
    monkeypatch.setattr(ev, "validate_patch", lambda *a, **k: _validation(True))
    monkeypatch.setattr(ev, "apply_patch", lambda *a, **k: "patched")
    monkeypatch.setattr(ev, "_diff_in_scope", lambda *a, **k: (False, ["module.py:40"]))
    captured = {}
    monkeypatch.setattr(ev, "propose_patch",
                        lambda finding, unit, **kw: (captured.update(kw), _patch())[1])
    out = ev._maybe_repair(_finding(), "u", "", "", _patch(), "orig", _Unit(), Path("x"), "t")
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


def test_surrounding_module_empty_when_only_imports():
    original = "import os\nimport hmac\ndef f():\n    return 1\n"

    class U:
        start_line = 3
        end_line = 4

    assert ev._surrounding_module(original, U()) == ""
