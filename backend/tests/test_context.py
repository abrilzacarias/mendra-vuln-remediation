"""Tests for context extraction (RF-SAST-02)."""

import pytest

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.context import ContextTooLarge, extract_target_unit


def _f(file_path, start_line, end_line=None, engine="semgrep", language="python",
       raw_output=None) -> Finding:
    return Finding(
        engine=FindingEngine(engine),
        severity=FindingSeverity.high,
        rule_id="r1",
        message="x",
        file_path=file_path,
        start_line=start_line,
        end_line=end_line or start_line,
        language=language,
        raw_output=raw_output or {},
    )


# ── Python AST ──────────────────────────────────────────────────────────────


def test_extracts_enclosing_function(tmp_path):
    src = (tmp_path / "app.py")
    src.write_text(
        "import os\n"
        "\n"
        "def safe_fn():\n"
        "    return 1\n"
        "\n"
        "def vulnerable(user_input):\n"
        "    os.system(user_input)  # the finding is here\n"
        "    return 0\n"
        "\n"
        "def other():\n"
        "    pass\n"
    )
    finding = _f("app.py", start_line=7)
    unit = extract_target_unit(finding, repo_root=tmp_path)
    assert "def vulnerable(user_input):" in unit.text
    assert "os.system" in unit.text
    assert "def safe_fn" not in unit.text
    assert "def other" not in unit.text
    assert unit.start_line == 6  # def vulnerable is on line 6
    assert unit.end_line >= 8


def test_extracts_enclosing_class_when_method_not_matched(tmp_path):
    src = (tmp_path / "svc.py")
    src.write_text(
        "class Service:\n"
        "    def __init__(self):\n"
        "        self.key = \"secret\"\n"  # finding on this line
        "\n"
        "    def run(self):\n"
        "        return self.key\n"
    )
    finding = _f("svc.py", start_line=3)
    unit = extract_target_unit(finding, repo_root=tmp_path)
    assert "def __init__" in unit.text  # smallest enclosing is the method, not the class


def test_falls_back_to_line_window_when_syntax_invalid(tmp_path):
    src = (tmp_path / "bad.py")
    src.write_text(
        "def broken(\n"
        "    this is not valid python\n"
        "    at all\n"
    )
    finding = _f("bad.py", start_line=2)
    unit = extract_target_unit(finding, repo_root=tmp_path)
    assert "this is not valid" in unit.text


# ── bracket fallback (non-Python) ───────────────────────────────────────────


def test_bracket_based_extraction_for_javascript(tmp_path):
    src = (tmp_path / "app.js")
    src.write_text(
        "const safe = () => 1;\n"
        "\n"
        "function vulnerable(input) {\n"
        "  eval(input);\n"
        "  return 0;\n"
        "}\n"
        "\n"
        "function other() { return 2; }\n"
    )
    finding = _f("app.js", start_line=4, language="javascript")
    unit = extract_target_unit(finding, repo_root=tmp_path)
    assert "function vulnerable(input)" in unit.text
    assert "eval(input)" in unit.text
    assert "function other" not in unit.text


# ── SCA manifest ───────────────────────────────────────────────────────────


def test_sca_returns_manifest_block_for_vulnerable_dep(tmp_path):
    src = (tmp_path / "requirements.txt")
    src.write_text("Django==2.2.0\nFlask==0.12.2\nrequests==2.19.0\n")
    finding = _f(
        "requirements.txt", start_line=0, engine="trivy", language="pip",
        raw_output={"PkgName": "Flask"},
    )
    unit = extract_target_unit(finding, repo_root=tmp_path)
    assert "Flask==0.12.2" in unit.text
    # +/- one line of context, not the whole file
    assert "requests==2.19.0" in unit.text  # one line after
    assert "Django==2.2.0" in unit.text  # one line before


# ── context-too-large (R6) ─────────────────────────────────────────────────


def test_raises_when_unit_exceeds_max_lines(tmp_path):
    big = "def huge():\n" + "    x = 1\n" * 500
    (tmp_path / "big.py").write_text(big)
    finding = _f("big.py", start_line=10)
    with pytest.raises(ContextTooLarge):
        extract_target_unit(finding, repo_root=tmp_path, max_lines=100)


# ── missing file ───────────────────────────────────────────────────────────


def test_missing_file_raises():
    finding = _f("does/not/exist.py", start_line=1)
    with pytest.raises(FileNotFoundError):
        extract_target_unit(finding, repo_root="/tmp")
