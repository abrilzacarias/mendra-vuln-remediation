"""RF-GATE-02 — post-patch regression gate.

Two checks on the patched working copy:
  1. rule_cleared: re-run the engine that originated the finding and check that
     the same rule_id no longer fires on the same file. (For Trivy SCA, we check
     the specific CVE-ID is gone.)
  2. diff_in_scope: compare the original file against the patched file and
     ensure every changed line sits inside {file_path}:{start_line}-{end_line}.
     Any out-of-scope change is a protocol violation by the model and must block
     publication.
"""

from __future__ import annotations

import difflib
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import structlog

from app.engines import gitleaks as gitleaks_engine
from app.engines import semgrep as semgrep_engine
from app.engines import trivy as trivy_engine
from app.models.finding import Finding, FindingEngine
from app.remediation.context import apply_patch

log = structlog.get_logger()


@dataclass
class RegressionResult:
    rule_cleared: bool
    diff_in_scope: bool
    out_of_scope_paths: list[str] = field(default_factory=list)
    error: str | None = None


def check_regression(
    finding: Finding,
    fixed_code: str,
    repo_root: str | Path,
    unit_start_line: int = 0,
    unit_end_line: int = 0,
) -> RegressionResult:
    """RF-GATE-02 end-to-end.

    unit_start_line / unit_end_line: the range of the original file that fixed_code
    replaces. (0, 0) → treat fixed_code as whole file (legacy behavior).
    """
    repo_root = Path(repo_root)
    original_path = repo_root / finding.file_path
    if not original_path.exists():
        return RegressionResult(
            rule_cleared=False, diff_in_scope=False,
            error=f"original file missing: {finding.file_path}",
        )
    original_source = original_path.read_text(encoding="utf-8", errors="replace")

    # Compute the full patched file content via splice.
    patched_source = apply_patch(original_source, fixed_code, unit_start_line, unit_end_line)

    # --- diff scope check (cheap; do it first) ---
    # RF-GATE-02: the LLM is handed the extracted target unit as its editing
    # surface and asked to return the whole unit rewritten. Judge the diff
    # against the same range. Fall back to the finding's own lines if the
    # caller did not pass unit coordinates (legacy whole-file-replace path).
    scope_start = unit_start_line or finding.start_line
    scope_end = unit_end_line or finding.end_line
    in_scope, oos = _diff_in_scope(
        original_source, patched_source, scope_start, scope_end,
        language=finding.language,
    )

    # --- rule re-run (expensive; subprocess per engine) ---
    # Build the patched tree as cheaply as the OS allows. Hardlinks on POSIX
    # make this O(file-count) instead of O(bytes); on Windows the stdlib
    # falls back to regular copy. The patched file is written as a real file
    # on top of the links so we never mutate the original.
    with tempfile.TemporaryDirectory(prefix="mendra_reg_") as scratch:
        scratch_dir = Path(scratch) / "repo"
        _materialize_patched_tree(repo_root, scratch_dir, finding.file_path, patched_source)
        cleared = _rule_cleared_on_patched_tree(finding, scratch_dir)

    return RegressionResult(
        rule_cleared=cleared,
        diff_in_scope=in_scope,
        out_of_scope_paths=oos,
    )


# ── diff scope ──────────────────────────────────────────────────────────────


def _diff_in_scope(
    original: str, patched: str, start_line: int, end_line: int,
    language: str | None = None,
) -> tuple[bool, list[str]]:
    """Return (in_scope, out_of_scope_line_descriptions). start/end are 1-indexed, inclusive.

    RF-GATE-02 scope exception: an out-of-scope hunk is accepted if every
    inserted line is a stdlib import (whitelist in app/remediation/
    stdlib_whitelist.py). This lets a secrets fix add `import os` to the top
    of the file without being rejected, while still blocking out-of-scope
    code changes or third-party imports.
    """
    orig_lines = original.splitlines(keepends=True)
    patched_lines = patched.splitlines(keepends=True)

    matcher = difflib.SequenceMatcher(a=orig_lines, b=patched_lines)
    oos: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        # orig lines [i1, i2) are modified. These are 0-indexed; the finding uses 1-indexed inclusive.
        orig_start_1based = i1 + 1
        orig_end_1based = i2  # i2 is exclusive 0-indexed → inclusive 1-indexed
        if orig_end_1based < start_line or orig_start_1based > end_line:
            # Scope exception: if the only out-of-scope change is INSERTIONS
            # of stdlib imports, accept the hunk. `tag == "insert"` means
            # i1 == i2 (nothing removed from original) and j2 > j1 (lines
            # added in patched). For replace / delete we stay strict —
            # removing or modifying out-of-scope lines is never allowed.
            if tag == "insert" and _only_stdlib_imports(
                patched_lines[j1:j2], language
            ):
                continue
            oos.append(f"lines {orig_start_1based}-{orig_end_1based}")

    return (len(oos) == 0, oos)


def _only_stdlib_imports(inserted_lines: list[str], language: str | None) -> bool:
    """True iff every non-blank line in `inserted_lines` is a whitelisted
    stdlib import. Blank lines are ignored (idiomatic to leave a blank line
    after the import block)."""
    from app.remediation.stdlib_whitelist import is_stdlib_import_line

    saw_import = False
    for line in inserted_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if not is_stdlib_import_line(line, language or ""):
            return False
        saw_import = True
    return saw_import


# ── rule re-run per engine ──────────────────────────────────────────────────


def _rule_cleared_on_patched_tree(finding: Finding, patched_tree: Path) -> bool:
    try:
        if finding.engine == FindingEngine.semgrep:
            return _semgrep_cleared(finding, patched_tree)
        if finding.engine == FindingEngine.trivy:
            return _trivy_cleared(finding, patched_tree)
        if finding.engine == FindingEngine.gitleaks:
            return _gitleaks_cleared(finding, patched_tree)
    except Exception as exc:
        log.error("gate02.rule_rerun_failed", engine=finding.engine.value, error=str(exc))
        return False
    return False


def _semgrep_cleared(finding: Finding, patched_tree: Path) -> bool:
    # Scope the Semgrep run to the single file this finding points at. Semgrep
    # loads the full rule pack regardless (one-time cost), but only exec'es
    # rules against the included path — N findings × 1 file is dramatically
    # faster than N findings × whole repo.
    results = semgrep_engine.run_semgrep(patched_tree, include_path=finding.file_path)
    for r in results:
        if (
            r.get("check_id") == finding.rule_id
            and r.get("path", "").endswith(finding.file_path)
        ):
            return False
    return True


def _trivy_cleared(finding: Finding, patched_tree: Path) -> bool:
    # Only the patched manifest counts: Trivy reports one hit per manifest, so
    # the same advisory in an untouched poetry.lock would otherwise veto every
    # bump of requirements.txt.
    manifest = finding.file_path.replace("\\", "/")
    pkg = (finding.raw_output or {}).get("PkgName", "")
    results = trivy_engine.run_trivy(patched_tree)
    for v in trivy_engine.iter_vulnerabilities(results):
        if (
            v.get("VulnerabilityID") == finding.rule_id
            and v.get("_target", "").replace("\\", "/") == manifest
            and (not pkg or v.get("PkgName", "").lower() == pkg.lower())
        ):
            return False
    return True


def _gitleaks_cleared(finding: Finding, patched_tree: Path) -> bool:
    # Build a tiny temp dir containing ONLY the patched file, scan that.
    # Gitleaks' --source only accepts directories, so we can't point it at a
    # single file directly — but a 1-file tree is 100-1000x faster than the
    # full working tree for a repo of any real size.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="mendra_gl_") as single:
        rel = Path(finding.file_path)
        target = Path(single) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        src = patched_tree / rel
        if not src.exists():
            return False
        target.write_bytes(src.read_bytes())
        # scan_tree_only=True: the single file has no .git, but setting the
        # flag keeps parity with how the full-tree path operates.
        results = gitleaks_engine.run_gitleaks(single, scan_tree_only=True)
    for r in results:
        if (
            r.get("RuleID") == finding.rule_id
            and r.get("File", "").endswith(finding.file_path)
        ):
            return False
    return True


# ── fast tree materialization ───────────────────────────────────────────────


def _materialize_patched_tree(
    src: Path, dst: Path, patched_rel_path: str, patched_source: str
) -> None:
    """Create `dst` as a cheap mirror of `src`, then overwrite the single
    patched file with `patched_source`.

    On POSIX we use hardlinks (`os.link`) via `shutil.copytree`'s
    `copy_function` hook — O(file-count) instead of O(bytes). The hardlinks
    share inodes with `src`, so writing to a link would mutate the original.
    We never do: the only write is to `patched_rel_path`, which we EXPLICITLY
    delete and re-create as a fresh file first.

    On Windows (which supports hardlinks in NTFS but is restricted by
    permissions in dev envs) we fall back to a normal deep copy. Slower but
    still correct.
    """
    use_hardlinks = os.name == "posix"
    if use_hardlinks:
        try:
            shutil.copytree(src, dst, copy_function=os.link, dirs_exist_ok=True)
        except OSError:
            # Different filesystems etc. → fall back to copy.
            shutil.copytree(src, dst, dirs_exist_ok=True)
    else:
        shutil.copytree(src, dst, dirs_exist_ok=True)

    patched_abs = dst / patched_rel_path
    # Replace the link with a brand-new file. unlink + write prevents
    # ever mutating the hardlinked inode.
    if patched_abs.exists():
        patched_abs.unlink()
    patched_abs.parent.mkdir(parents=True, exist_ok=True)
    patched_abs.write_text(patched_source, encoding="utf-8")
