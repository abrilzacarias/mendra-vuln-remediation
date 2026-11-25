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
    # ast | bracket | line_window | manifest. `line_window` means no logical
    # unit enclosed the finding and ±20 lines were sent instead.
    kind: str = ""


class ContextTooLarge(Exception):
    """Raised when the extracted unit exceeds the model's context window (R6).
    Carries the unit so telemetry can count the tokens it would have needed."""

    def __init__(self, message: str, unit: TargetUnit | None = None) -> None:
        super().__init__(message)
        self.unit = unit


def apply_patch(original: str, fixed_unit: str, start_line: int, end_line: int) -> str:
    """Splice fixed_unit into original, replacing lines [start_line, end_line]
    (1-indexed, inclusive). Preserves everything outside that range.

    When the LLM's fixed_unit begins with stdlib `import` lines (as the
    system prompt invites — see system.txt), a naive splice would place
    them wherever the target unit lives. For a decorated Flask handler whose
    target unit starts at `def ...` (decorators are not part of the AST
    FunctionDef range), the imports land between `@app.route(...)` and
    `def` and produce a SyntaxError. We peel those leading stdlib imports
    off fixed_unit and relocate them to the file's module-level import
    block before splicing the rest. The GATE-02 stdlib_whitelist exception
    then accepts the resulting out-of-scope import hunk.
    """
    # The model always answers with \n. Splicing that into a file that uses
    # \r\n throughout would mix endings, and the MR would show every line as
    # changed, so a consistently CRLF file is spliced as LF and converted back.
    if "\r\n" in original and original.count("\n") == original.count("\r\n"):
        lf = apply_patch(original.replace("\r\n", "\n"), fixed_unit.replace("\r\n", "\n"), start_line, end_line)
        return lf.replace("\n", "\r\n")

    if start_line <= 0 or end_line <= 0 or start_line > end_line:
        # No valid range → caller probably wants whole-file replace
        return fixed_unit if fixed_unit.endswith("\n") else fixed_unit + "\n"

    leading_imports, body = _split_leading_stdlib_imports(original, fixed_unit)

    lines = original.splitlines(keepends=True)
    start_idx = start_line - 1
    end_idx = end_line

    before = lines[:start_idx]
    after = lines[end_idx:]

    # Make sure the replacement ends with a newline so the splice doesn't glue lines together
    if body and not body.endswith("\n"):
        body += "\n"

    patched = "".join(before) + body + "".join(after)

    if leading_imports:
        patched = _inject_imports_at_module_top(patched, leading_imports)

    return patched


def _split_leading_stdlib_imports(
    original: str, fixed_unit: str
) -> tuple[list[str], str]:
    """Peel leading stdlib imports off fixed_unit if `original` is Python.

    Returns (imports, body_without_imports). Blank lines interleaved with
    the leading imports are consumed. For non-Python sources (anything that
    doesn't parse as Python), returns ([], fixed_unit) — the old behavior.
    """
    try:
        ast.parse(original)
    except SyntaxError:
        return [], fixed_unit

    from app.remediation.stdlib_whitelist import is_stdlib_import_line

    # The model often repeats imports the file already has (third-party ones
    # included). Peeling those adds no dependency (invariant 5) and the
    # injector dedupes them, so they never surface as an out-of-scope hunk.
    existing = {
        line.strip() for line in original.splitlines()
        if line.startswith(("import ", "from "))
    }

    def peelable(line: str) -> bool:
        return is_stdlib_import_line(line, "python") or line.strip() in existing

    lines = fixed_unit.splitlines(keepends=True)
    imports: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            # Blank line: consume only if followed by another peelable import.
            # Otherwise it belongs to the body (e.g. the blank between the
            # fix's docstring and its first statement).
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines) and peelable(lines[j]):
                i += 1
                continue
            break
        if peelable(line):
            imports.append(line)
            i += 1
            continue
        break

    # The blank that separated the peeled imports from the def is not part of
    # the unit; left in, it lands above the def as an out-of-scope insertion
    # (RF-GATE-02).
    if imports:
        while i < len(lines) and not lines[i].strip():
            i += 1
    body = "".join(lines[i:])
    return imports, body


def _inject_imports_at_module_top(source: str, new_imports: list[str]) -> str:
    """Insert new_imports after the last top-level import in source.

    If no imports exist, insert after a module docstring if present, else at
    the top. Deduplicates against existing imports (whitespace-normalized).
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source  # don't make a broken file worse

    existing = {line.strip() for line in source.splitlines() if line.strip()}
    unique_new: list[str] = []
    for imp in new_imports:
        if imp.strip() in existing:
            continue
        if not imp.endswith("\n"):
            imp += "\n"
        unique_new.append(imp)
    if not unique_new:
        return source

    # Determine 1-indexed line AFTER which to insert.
    insert_after = 0
    for node in tree.body:
        if isinstance(node, ast.Import | ast.ImportFrom):
            insert_after = getattr(node, "end_lineno", None) or node.lineno
        elif (
            insert_after == 0
            and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            # Module docstring: imports should land after it.
            insert_after = getattr(node, "end_lineno", None) or node.lineno
        else:
            break

    lines = source.splitlines(keepends=True)
    return "".join(lines[:insert_after]) + "".join(unique_new) + "".join(lines[insert_after:])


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
            f"Target unit has {line_count} lines, exceeds max_lines={max_lines}", unit=unit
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
        kind="ast",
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
        kind="bracket",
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
        kind="line_window",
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
        return TargetUnit(text=text, start_line=finding.start_line, end_line=finding.end_line,
                          kind="manifest")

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
                    kind="manifest",
                )

    # Nothing matched — give the LLM the whole file as a last resort
    return TargetUnit(text=source, start_line=1, end_line=len(lines), kind="manifest")
