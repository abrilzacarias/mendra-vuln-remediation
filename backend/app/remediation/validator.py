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
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

import structlog

from app.models.finding import Finding, FindingEngine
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

        # SCA manifests: parse with the format's own grammar; tests don't apply to a version bump
        if finding.engine == FindingEngine.trivy:
            compiles, err = _check_manifest(target)
            return ValidationResult(compiles=compiles, tests_pass=None, error=err)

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
        # The source goes through stdin: esbuild >= 0.18 rejects a bare
        # --loader next to a file path.
        result = subprocess.run(
            [*esbuild_cmd, f"--loader={loader}", "--log-level=error", f"--sourcefile={file_path.name}"],
            capture_output=True, text=True, timeout=15,
            input=file_path.read_text(encoding="utf-8"),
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


# ── manifest check (SCA) ────────────────────────────────────────────────────


_TOML_MANIFESTS = {"Pipfile", "poetry.lock", "uv.lock", "Cargo.lock"}
_JSON_MANIFESTS = {"composer.lock"}

# PEP 508 requirement, reduced to what a pinned requirements file contains:
# name[extras] (version clauses | @ url) ; markers. `packaging` is not a
# declared dependency, so the grammar lives here.
_VERSION_CLAUSE = r"(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+"
_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"(?:\s*\[\s*[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\s*\])?"
    rf"(?:\s*(?:\(\s*{_VERSION_CLAUSE}(?:\s*,\s*{_VERSION_CLAUSE})*\s*\)"
    rf"|{_VERSION_CLAUSE}(?:\s*,\s*{_VERSION_CLAUSE})*"
    r"|@\s*\S+))?"
    r"\s*(?:;.*)?$"
)


def _check_manifest(file_path: Path) -> tuple[bool | None, str | None]:
    """Return (well_formed, error). `None` = no parser for this manifest format."""
    name = file_path.name
    try:
        source = file_path.read_text(encoding="utf-8")
        if file_path.suffix == ".toml" or name in _TOML_MANIFESTS:
            tomllib.loads(source)
        elif file_path.suffix == ".json" or name in _JSON_MANIFESTS:
            json.loads(source)
        elif file_path.suffix == ".xml":
            ET.fromstring(source)
        elif file_path.suffix in (".txt", ".in"):
            return _check_requirements(source)
        else:
            log.info("validator.skipped_unknown_manifest", file=name)
            return None, f"no manifest parser for '{name}'"
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, ET.ParseError, UnicodeDecodeError) as exc:
        return False, f"malformed manifest {name}: {exc}"
    return True, None


def _check_requirements(source: str) -> tuple[bool, str | None]:
    logical = source.replace("\\\r\n", " ").replace("\\\n", " ")
    for lineno, line in enumerate(logical.splitlines(), start=1):
        text = re.sub(r"(^|\s)#.*$", "", line).strip()
        # Option lines (-r, -e, --index-url, ...) and local/URL requirements
        # are not version pins; the bumper never writes them.
        if not text or text.startswith(("-", ".", "/")) or "://" in text.split(";")[0].split("@")[0]:
            continue
        text = re.sub(r"\s--hash[=\s]\S+", "", text).strip()
        if not _REQUIREMENT.match(text):
            return False, f"malformed requirement at line {lineno}: {line.strip()[:200]}"
    return True, None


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


# ── full project suite (telemetry only) ─────────────────────────────────────


_PYTEST_COUNT = re.compile(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed)")
_PYTEST_STATUS = {0: "passed", 1: "failed", 5: "no_tests"}


def run_project_tests(
    repo_root: str | Path,
    finding: Finding | None = None,
    fixed_code: str | None = None,
    unit_start_line: int = 0,
    unit_end_line: int = 0,
    timeout_seconds: int = 300,
) -> dict:
    """Run the whole pytest suite of the repo, patched when `fixed_code` is
    given, unpatched (baseline) otherwise. Telemetry only: the result is
    logged and never reaches RF-VAL-02, so it lives apart from validate_patch."""
    if finding is not None and (finding.language or "").lower() not in ("python", "py"):
        return {"status": "unsupported", "language": finding.language}

    with tempfile.TemporaryDirectory(prefix="mendra_suite_") as scratch:
        tree = Path(scratch) / "repo"
        shutil.copytree(repo_root, tree, ignore=shutil.ignore_patterns(".git"))
        if finding is not None and fixed_code is not None:
            target = tree / finding.file_path
            original = target.read_text(encoding="utf-8", errors="replace")
            target.write_text(apply_patch(original, fixed_code, unit_start_line, unit_end_line),
                              encoding="utf-8")
        started = time.perf_counter()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider"],
                cwd=tree, capture_output=True, text=True, timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "duration_s": round(time.perf_counter() - started, 3)}

    tail = result.stdout.strip().splitlines()[-1:] or [""]
    counts = {kind.rstrip("s") if kind.startswith("error") else kind: int(n)
              for n, kind in _PYTEST_COUNT.findall(tail[0])}
    return {
        "status": _PYTEST_STATUS.get(result.returncode, "error"),
        "exit_code": result.returncode,
        "counts": counts,
        "duration_s": round(time.perf_counter() - started, 3),
        "summary": tail[0][:300],
    }
