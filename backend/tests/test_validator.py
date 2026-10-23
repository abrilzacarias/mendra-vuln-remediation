"""Tests for RF-VAL-01 (patch validation)."""

import shutil

import pytest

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


def test_unknown_language_returns_none_not_true(tmp_path):
    """Previously returned True for unknown languages, which polluted the
    `syntactic_valid` KPI with patches whose compile check never ran. Now
    None signals "not verified" so metrics can exclude it."""
    (tmp_path / "x.rb").write_text("puts 'hi'\n")
    fixed = "puts 'bye'\n"
    f = _f("x.rb", language="ruby")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is None
    assert "ruby" in (result.error or "").lower()


def test_patch_does_not_mutate_original_tree(tmp_path):
    (tmp_path / "app.py").write_text("def original(): pass\n")
    validate_patch(_f("app.py"), "def changed(): return 1\n", tmp_path)
    # Original file untouched — validation uses a scratch copy
    assert (tmp_path / "app.py").read_text() == "def original(): pass\n"


# ── TypeScript via esbuild ──────────────────────────────────────────────────


def _esbuild_actually_runs() -> bool:
    """npx is on PATH almost everywhere, but `npx --no-install esbuild` only
    succeeds when esbuild is already locally installed. Probe it instead of
    guessing from PATH."""
    import subprocess
    if shutil.which("esbuild") is not None:
        return True
    if shutil.which("npx") is None:
        return False
    try:
        r = subprocess.run(
            ["npx", "--no-install", "esbuild", "--version"],
            capture_output=True, text=True, timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


_HAS_ESBUILD = _esbuild_actually_runs()


@pytest.mark.skipif(not _HAS_ESBUILD, reason="esbuild not available on PATH")
def test_valid_typescript_patch_compiles(tmp_path):
    """`const x: number = 1` is valid TS but was previously rejected because
    `node --check` only accepts JS syntax."""
    (tmp_path / "handler.ts").write_text("export const old: string = 'x';\n")
    fixed = "export const fixed: number = 42;\n"
    f = _f("handler.ts", language="ts")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is True, f"got {result}"


@pytest.mark.skipif(not _HAS_ESBUILD, reason="esbuild not available on PATH")
def test_broken_typescript_patch_fails_compile(tmp_path):
    (tmp_path / "handler.ts").write_text("export const old: string = 'x';\n")
    fixed = "export const broken: = ;\n"  # syntactically broken
    f = _f("handler.ts", language="ts")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is False
    assert result.error


@pytest.mark.skipif(not _HAS_ESBUILD, reason="esbuild not available on PATH")
def test_typescript_tsx_file_uses_tsx_loader(tmp_path):
    (tmp_path / "comp.tsx").write_text("export const C = () => <div/>;\n")
    fixed = "export const C = () => <span className='x'/>;\n"
    f = _f("comp.tsx", language="tsx")
    result = validate_patch(f, fixed, tmp_path)
    assert result.compiles is True


def test_missing_toolchain_returns_none_not_true(tmp_path, monkeypatch):
    """When neither esbuild nor npx is on PATH, the previous code returned
    True (lie). Now None signals "not verified"."""
    monkeypatch.setattr("shutil.which", lambda _: None)
    (tmp_path / "handler.ts").write_text("const x = 1;\n")
    f = _f("handler.ts", language="ts")
    result = validate_patch(f, "const y = 2;\n", tmp_path)
    assert result.compiles is None
    assert "esbuild" in (result.error or "").lower()
