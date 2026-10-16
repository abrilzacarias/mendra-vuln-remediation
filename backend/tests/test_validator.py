"""Tests for RF-VAL-01 (patch validation)."""

from pathlib import Path

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.validator import validate_patch


def _f(file_path, language="python", start_line=1, end_line=1, engine="semgrep"):
    return Finding(
        engine=FindingEngine(engine),
        severity=FindingSeverity.high,
        rule_id="r1", message="x",
        file_path=file_path, start_line=start_line, end_line=end_line,
        language=language, raw_output={},
    )


def test_valid_python_patch_compiles(tmp_path):
    (tmp_path / "app.py").write_text("def old(): pass\n")
    fixed = "def fixed():\n    return 1\n"
    result = validate_patch(_f("app.py"), fixed, tmp_path)
    assert result.compiles is True
    assert result.tests_pass is None  # run_tests=False by default


def test_syntactically_broken_patch_fails_compile(tmp_path):
    (tmp_path / "app.py").write_text("def old(): pass\n")
    fixed = "def broken(:\n"  # missing paren
    result = validate_patch(_f("app.py"), fixed, tmp_path)
    assert result.compiles is False
    assert "SyntaxError" in (result.error or "")


def test_sca_language_is_treated_as_always_compilable(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask==0.12.2\n")
    fixed = "Flask==2.0.0\n"
    f = _f("requirements.txt", language="pip", engine="trivy")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is True
    assert result.tests_pass is None


def test_unknown_language_skips_compile_check(tmp_path):
    (tmp_path / "x.rb").write_text("puts 'hi'\n")
    fixed = "puts 'bye'\n"
    f = _f("x.rb", language="ruby")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is True  # optimistic skip


def test_patch_does_not_mutate_original_tree(tmp_path):
    (tmp_path / "app.py").write_text("def original(): pass\n")
    validate_patch(_f("app.py"), "def changed(): return 1\n", tmp_path)
    # Original file untouched — validation uses a scratch copy
    assert (tmp_path / "app.py").read_text() == "def original(): pass\n"
