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
    in_scope, oos = _diff_in_scope(
        original_source, patched_source, finding.start_line, finding.end_line
    )

    # --- rule re-run (expensive; subprocess per engine) ---
    with tempfile.TemporaryDirectory(prefix="mendra_reg_") as scratch:
        scratch_dir = Path(scratch) / "repo"
        shutil.copytree(repo_root, scratch_dir, dirs_exist_ok=True)
        (scratch_dir / finding.file_path).write_text(patched_source, encoding="utf-8")
        cleared = _rule_cleared_on_patched_tree(finding, scratch_dir)

    return RegressionResult(
        rule_cleared=cleared,
        diff_in_scope=in_scope,
        out_of_scope_paths=oos,
    )


# ── diff scope ──────────────────────────────────────────────────────────────


def _diff_in_scope(
    original: str, patched: str, start_line: int, end_line: int
) -> tuple[bool, list[str]]:
    """Return (in_scope, out_of_scope_line_descriptions). start/end are 1-indexed, inclusive."""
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
            oos.append(f"lines {orig_start_1based}-{orig_end_1based}")

    return (len(oos) == 0, oos)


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
    results = semgrep_engine.run_semgrep(patched_tree)
    for r in results:
        if (
            r.get("check_id") == finding.rule_id
            and r.get("path", "").endswith(finding.file_path)
        ):
            return False
    return True


def _trivy_cleared(finding: Finding, patched_tree: Path) -> bool:
    results = trivy_engine.run_trivy(patched_tree)
    for v in trivy_engine.iter_vulnerabilities(results):
        if v.get("VulnerabilityID") == finding.rule_id:
            return False
    return True


def _gitleaks_cleared(finding: Finding, patched_tree: Path) -> bool:
    # scan_tree_only=True: inspect the patched filesystem, not the copied
    # .git history. Without this, a secret still present in prior commits
    # keeps firing even though the patched file no longer contains it, and
    # every secret patch is unfairly discarded.
    results = gitleaks_engine.run_gitleaks(patched_tree, scan_tree_only=True)
    for r in results:
        if (
            r.get("RuleID") == finding.rule_id
            and r.get("File", "").endswith(finding.file_path)
        ):
            return False
    return True
