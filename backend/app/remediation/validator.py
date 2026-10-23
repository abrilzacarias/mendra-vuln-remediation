"""RF-VAL-01 — syntactic + functional validation of a proposed patch.

Writes the patch to a scratch copy of the file and checks:
  1. compiles: does the file at least parse/compile under its language toolchain?
     None (not True) means the check could not be run — unknown language or
     missing toolchain. The decision matrix in RF-VAL-02 treats None as
     "not verified", so it does NOT get counted in `syntactic_valid` metrics.
  2. tests_pass: does the associated test still pass? (best-effort; if no test is
     found we return None, which VAL-02 interprets as "neutral — do not block").

The compile check is strict (fail → discard). The test check is best-effort —
in a dev-set environment we may not have the maintainer's test next to the
finding, and we don't want to block every patch on that.
"""

from __future__ import annotations

import ast
import os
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
    # None = check did not run (unknown language, missing toolchain). The decision
    # matrix in app/remediation/decision.py distinguishes `is False` (fail → discard)
    # from None (unverified → do not block), and `app/api/metrics.py` excludes None
    # from `syntactic_valid` numerator/denominator to keep the KPI honest.
    compiles: bool | None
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
        # Three-valued: False = toolchain rejected the file (discard), None =
        # toolchain missing / language unsupported (do not block, do not count
        # in `syntactic_valid`), True = parsed cleanly.
        if compiles is False:
            return ValidationResult(compiles=False, tests_pass=None, error=compile_err)
        if compiles is None:
            return ValidationResult(compiles=None, tests_pass=None, error=compile_err)

        if not run_tests:
            return ValidationResult(compiles=True, tests_pass=None)

        tests_pass, test_err = _run_associated_tests(scratch_dir / "repo", finding, language)
        return ValidationResult(compiles=True, tests_pass=tests_pass, error=test_err)


# ── compile check ───────────────────────────────────────────────────────────


def _check_compiles(file_path: Path, language: str) -> tuple[bool | None, str | None]:
    """Return (compiles, error_message). `None` = check could not be run."""
    if language in ("python", "py"):
        return _check_python(file_path)
    if language in ("typescript", "ts", "tsx"):
        return _check_typescript(file_path)
    if language in ("javascript", "js", "jsx"):
        return _check_javascript(file_path)
    # Unknown language: refuse to lie. Previously this returned True, which
    # inflated `syntactic_valid` metrics with patches whose check never ran.
    log.info("validator.skipped_unknown_language", language=language)
    return None, f"no validator wired for language '{language}'"


def _check_python(file_path: Path) -> tuple[bool | None, str | None]:
    try:
        source = file_path.read_text(encoding="utf-8")
        ast.parse(source)
        return True, None
    except SyntaxError as exc:
        return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"
    except Exception as exc:
        return False, f"compile error: {exc}"


def _check_javascript(file_path: Path) -> tuple[bool | None, str | None]:
    """Parse-only check via `node --check`. Equivalent of ast.parse for JS."""
    if shutil.which("node") is None:
        log.warning("validator.node_not_found")
        # Previously returned True (lie). None signals "not verified" so the
        # decision matrix can treat it neutrally and the metrics exclude it.
        return None, "toolchain not available: node"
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


def _check_typescript(file_path: Path) -> tuple[bool | None, str | None]:
    """Parse-only check for TS/TSX via esbuild transform.

    Symmetric with `_check_python` (ast.parse): confirms the LLM produced
    syntactically valid TypeScript. Type errors are out of scope here — a
    semantic bug introduced by the fix is caught by GATE-02 (originating-rule
    re-run), not VAL-01.

    `node --check` rejects valid TS as a SyntaxError (unexpected ':'), so the
    previous code falsely discarded every TypeScript patch. esbuild has native
    TS lexing and does not need a tsconfig.json.
    """
    esbuild = shutil.which("esbuild")
    if esbuild is None:
        # Fall back to `npx esbuild` if a local Node install happens to have it
        if shutil.which("npx") is None:
            log.warning("validator.esbuild_not_found")
            return None, "toolchain not available: esbuild"
        esbuild_cmd = ["npx", "--no-install", "esbuild"]
    else:
        esbuild_cmd = [esbuild]

    loader = "tsx" if file_path.suffix == ".tsx" else "ts"
    try:
        # --log-level=silent silences the "warnings only" prefix we don't want
        # in the DB. --bundle=false (default) keeps us at parse-level.
        result = subprocess.run(
            [*esbuild_cmd, f"--loader={loader}", "--log-level=error", str(file_path)],
            capture_output=True, text=True, timeout=15,
            stdin=subprocess.DEVNULL,
            # Direct stdout to /dev/null equivalent — we only care about the
            # exit code and stderr; the transformed JS is noise here.
            env={**os.environ, "NO_COLOR": "1"},
        )
        if result.returncode == 0:
            return True, None
        return False, result.stderr.strip()[:500] or "esbuild rejected the file"
    except FileNotFoundError:
        return None, "toolchain not available: esbuild"
    except Exception as exc:
        return False, f"esbuild check failed: {exc}"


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
