"""RF-SAST-02 — context preparation.

Given a Finding, extract the minimal logical unit of code that contains it:
a function/method/class for source code, or the relevant manifest block for
dependency findings.

Returns a TargetUnit with the unit's text AND its line range in the original
file. Downstream code uses the range to splice the LLM's `fixed_code` back
into the full file (rather than overwriting the whole file).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import structlog

from app.models.finding import Finding, FindingEngine

log = structlog.get_logger()


@dataclass
class TargetUnit:
    text: str
    start_line: int  # 1-indexed, inclusive
    end_line: int    # 1-indexed, inclusive


class ContextTooLarge(Exception):
    """Raised when the extracted unit exceeds the model's context window (R6)."""


def apply_patch(original: str, fixed_unit: str, start_line: int, end_line: int) -> str:
    """Splice fixed_unit into original, replacing lines [start_line, end_line]
    (1-indexed, inclusive). Preserves everything outside that range."""
    if start_line <= 0 or end_line <= 0 or start_line > end_line:
        # No valid range → caller probably wants whole-file replace
        return fixed_unit if fixed_unit.endswith("\n") else fixed_unit + "\n"

    lines = original.splitlines(keepends=True)
    start_idx = start_line - 1
    end_idx = end_line

    before = lines[:start_idx]
    after = lines[end_idx:]

    # Make sure the replacement ends with a newline so the splice doesn't glue lines together
    if fixed_unit and not fixed_unit.endswith("\n"):
        fixed_unit += "\n"

    return "".join(before) + fixed_unit + "".join(after)


def extract_target_unit(
    finding: Finding,
    repo_root: str | Path,
    max_lines: int = 400,
) -> TargetUnit:
    """Return the TargetUnit containing the finding.

    Raises ContextTooLarge when the extracted unit exceeds max_lines (R6).
    """
    repo_root = Path(repo_root)

    if finding.engine == FindingEngine.trivy:
        return _extract_manifest_block(finding, repo_root, max_lines)

    file_path = repo_root / finding.file_path
    if not file_path.exists():
        raise FileNotFoundError(f"Target file not found: {file_path}")

    source = file_path.read_text(encoding="utf-8", errors="replace")
    lang = (finding.language or "").lower()

    if lang in ("python", "py"):
        unit = _python_unit(source, finding.start_line, finding.end_line)
    else:
        unit = _bracket_unit(source, finding.start_line, finding.end_line)

    if unit is None:
        unit = _line_window(source, finding.start_line, finding.end_line, pad=20)

    line_count = unit.text.count("\n") + 1
    if line_count > max_lines:
        raise ContextTooLarge(
            f"Target unit has {line_count} lines, exceeds max_lines={max_lines}"
        )

    log.info("context.extracted", file=finding.file_path, lines=line_count,
             range=f"{unit.start_line}-{unit.end_line}")
    return unit


# ── Python AST ───────────────────────────────────────────────────────────────


def _python_unit(source: str, start_line: int, end_line: int) -> TargetUnit | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    candidates: list[ast.AST] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        node_end = getattr(node, "end_lineno", None) or node.lineno
        if node.lineno <= start_line and node_end >= end_line:
            candidates.append(node)

    if not candidates:
        return None

    smallest = min(candidates, key=lambda n: (getattr(n, "end_lineno", n.lineno) - n.lineno))
    lines = source.splitlines(keepends=True)
    start_idx = smallest.lineno - 1
    end_idx = getattr(smallest, "end_lineno", smallest.lineno)
    return TargetUnit(
        text="".join(lines[start_idx:end_idx]),
        start_line=smallest.lineno,
        end_line=end_idx,
    )


# ── bracket-balance (C-family fallback) ──────────────────────────────────────


def _bracket_unit(source: str, start_line: int, end_line: int) -> TargetUnit | None:
    lines = source.splitlines(keepends=True)
    idx = min(start_line - 1, len(lines) - 1)

    unit_start = None
    for i in range(idx, -1, -1):
        if "{" in lines[i]:
            unit_start = i
            break
    if unit_start is None:
        return None

    depth = 0
    unit_end = None
    for i in range(unit_start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0:
            unit_end = i + 1
            break
    if unit_end is None or unit_end < end_line:
        return None

    return TargetUnit(
        text="".join(lines[unit_start:unit_end]),
        start_line=unit_start + 1,
        end_line=unit_end,
    )


# ── fallback: ±N line window ─────────────────────────────────────────────────


def _line_window(source: str, start_line: int, end_line: int, pad: int) -> TargetUnit:
    lines = source.splitlines(keepends=True)
    start = max(0, start_line - 1 - pad)
    end = min(len(lines), end_line + pad)
    return TargetUnit(
        text="".join(lines[start:end]),
        start_line=start + 1,
        end_line=end,
    )


# ── manifest extraction for SCA findings ─────────────────────────────────────


def _extract_manifest_block(finding: Finding, repo_root: Path, max_lines: int) -> TargetUnit:
    file_path = repo_root / finding.file_path
    if not file_path.exists():
        raise FileNotFoundError(f"Manifest not found: {file_path}")

    source = file_path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()

    pkg_name = (finding.raw_output or {}).get("PkgName", "")

    # If start_line/end_line are set (new behavior from the Trivy parser), use them.
    # Return just that single line as the unit — the LLM should bump the version
    # in place without touching surrounding deps.
    if finding.start_line > 0 and finding.end_line > 0:
        start_idx = finding.start_line - 1
        end_idx = finding.end_line
        text = "\n".join(lines[start_idx:end_idx]) + "\n"
        return TargetUnit(text=text, start_line=finding.start_line, end_line=finding.end_line)

    # Legacy / fallback: search by PkgName
    if pkg_name:
        for i, line in enumerate(lines):
            if pkg_name.lower() in line.lower():
                start = max(0, i - 1)
                end = min(len(lines), i + 2)
                return TargetUnit(
                    text="\n".join(lines[start:end]) + "\n",
                    start_line=start + 1,
                    end_line=end,
                )

    # Nothing matched — give the LLM the whole file as a last resort
    return TargetUnit(text=source, start_line=1, end_line=len(lines))
