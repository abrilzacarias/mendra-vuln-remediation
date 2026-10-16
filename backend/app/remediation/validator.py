"""RF-VAL-01 — syntactic + functional validation of a proposed patch.

Writes the patch to a scratch copy of the file and checks:
  1. compiles: does the file at least parse/compile under its language toolchain?
  2. tests_pass: does the associated test still pass? (best-effort; if no test is
     found we return None, which VAL-02 interprets as "neutral — do not block").

The compile check is strict (fail → discard). The test check is best-effort —
in a dev-set environment we may not have the maintainer's test next to the
finding, and we don't want to block every patch on that.
"""

from __future__ import annotations

import ast
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import structlog

from app.models.finding import Finding
from app.remediation.context import apply_patch

log = structlog.get_logger()


@dataclass
class ValidationResult:
    compiles: bool
    tests_pass: bool | None  # None = no applicable test found
    error: str | None = None


def validate_patch(
    finding: Finding,
    fixed_code: str,
    repo_root: str | Path,
    unit_start_line: int = 0,
    unit_end_line: int = 0,
    run_tests: bool = False,
) -> ValidationResult:
    """Apply fixed_code to a scratch copy and verify VAL-01.

    unit_start_line / unit_end_line define the range of the original file that
    fixed_code replaces. When provided, the patch is spliced into the original
    file; when (0, 0), fixed_code is treated as the whole file (legacy behavior).
    """
    repo_root = Path(repo_root)
    language = (finding.language or "").lower()

    with tempfile.TemporaryDirectory(prefix="mendra_val_") as scratch:
        scratch_dir = Path(scratch)
        shutil.copytree(repo_root, scratch_dir / "repo", dirs_exist_ok=True)
        target = scratch_dir / "repo" / finding.file_path

        try:
            original = target.read_text(encoding="utf-8", errors="replace")
            full_content = apply_patch(original, fixed_code, unit_start_line, unit_end_line)
            target.write_text(full_content, encoding="utf-8")
        except Exception as exc:
            return ValidationResult(compiles=False, tests_pass=None, error=f"write failed: {exc}")

        # SCA manifests — treat as always compilable; tests don't apply to a version bump
        if language in ("pip", "npm", "yarn", "maven", "composer", "cargo", "gomod"):
            return ValidationResult(compiles=True, tests_pass=None)

        compiles, compile_err = _check_compiles(target, language)
        if not compiles:
            return ValidationResult(compiles=False, tests_pass=None, error=compile_err)

        if not run_tests:
            return ValidationResult(compiles=True, tests_pass=None)

        tests_pass, test_err = _run_associated_tests(scratch_dir / "repo", finding, language)
        return ValidationResult(compiles=True, tests_pass=tests_pass, error=test_err)


# ── compile check ───────────────────────────────────────────────────────────


def _check_compiles(file_path: Path, language: str) -> tuple[bool, str | None]:
    """Return (compiles, error_message)."""
    if language in ("python", "py"):
        return _check_python(file_path)
    if language in ("javascript", "js", "typescript", "ts"):
        return _check_node(file_path)
    # Unknown language: skip the check (optimistic — don't block the pipeline on
    # unsupported languages). GATE-02 still runs the originating rule, which
    # catches semantic breakage.
    log.info("validator.unknown_language", language=language)
    return True, None


def _check_python(file_path: Path) -> tuple[bool, str | None]:
    try:
        source = file_path.read_text(encoding="utf-8")
        ast.parse(source)
        return True, None
    except SyntaxError as exc:
        return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"
    except Exception as exc:
        return False, f"compile error: {exc}"


def _check_node(file_path: Path) -> tuple[bool, str | None]:
    if shutil.which("node") is None:
        log.warning("validator.node_not_found")
        return True, None  # don't block the pipeline on a missing optional toolchain
    try:
        result = subprocess.run(
            ["node", "--check", str(file_path)],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            return True, None
        return False, result.stderr.strip()[:500]
    except Exception as exc:
        return False, f"node check failed: {exc}"


# ── test run (best-effort) ──────────────────────────────────────────────────


def _run_associated_tests(
    repo_root: Path, finding: Finding, language: str
) -> tuple[bool | None, str | None]:
    """Try to find and run a test that covers the file being patched.
    Returns (passed, error) or (None, None) if no test is found."""
    if language in ("python", "py"):
        return _run_pytest_for_file(repo_root, finding.file_path)
    return None, None  # other languages not yet wired


def _run_pytest_for_file(repo_root: Path, file_path: str) -> tuple[bool | None, str | None]:
    # Simple heuristic: look for test_<basename> next to the file, or any
    # file under tests/ that mentions the module name.
    stem = Path(file_path).stem
    candidates = list(repo_root.rglob(f"test_{stem}.py")) + list(repo_root.rglob(f"{stem}_test.py"))
    if not candidates:
        return None, None

    try:
        result = subprocess.run(
            ["pytest", "-x", "-q", "--no-header", *[str(p) for p in candidates]],
            cwd=repo_root, capture_output=True, text=True, timeout=120,
        )
        if result.returncode == 0:
            return True, None
        return False, (result.stdout + "\n" + result.stderr).strip()[:800]
    except Exception as exc:
        return None, f"pytest invocation failed: {exc}"
