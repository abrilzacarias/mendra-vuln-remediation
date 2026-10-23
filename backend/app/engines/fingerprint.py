"""RF-GATE-01 — stable finding identity across scans.

Each engine naturally emits a slightly different "identity" per finding:
Semgrep has `check_id`, Trivy has `(VulnerabilityID, PkgName)`, Gitleaks
has a `Fingerprint` that unfortunately varies between history and
working-tree passes. None of them resist a code refactor that only
moves lines around.

The fingerprint computed here is a short (16 char) SHA-256 digest that:
  - is deterministic (same bug → same fingerprint across scans),
  - resists line-number shifts (uses the enclosing symbol, not the line),
  - stays comparable across engines (always the same 16-char form).

The remediation gate uses it to detect "we already proposed a fix for
this specific bug" and skip re-inferring, avoiding duplicate MRs on
unmerged patches.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any


def _digest(parts: list[str]) -> str:
    joined = "|".join(parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


# ── Semgrep ─────────────────────────────────────────────────────────────────


def semgrep_fingerprint(raw: dict[str, Any], repo_path: str | Path | None = None) -> str:
    """`engine | rule_id | file_path | enclosing_symbol`.

    `enclosing_symbol` resists line-number shifts within the same function.
    When we can't parse the file (missing path, non-Python, syntax error),
    we fall back to a line-chunk bucket (every 100 lines) so a tiny edit
    doesn't invalidate the fingerprint but a large edit does.
    """
    rule_id = raw.get("check_id") or ""
    file_path = raw.get("path") or ""
    start_line = (raw.get("start") or {}).get("line", 0)
    end_line = (raw.get("end") or {}).get("line", 0)

    symbol = _enclosing_symbol(repo_path, file_path, start_line, end_line)
    if not symbol:
        # Fallback: coarse line bucket. 100 lines is wide enough that
        # cosmetic edits don't shift it; narrow enough that a different
        # function in the same file hashes differently.
        symbol = f"chunk-{start_line // 100}"

    return _digest(["semgrep", rule_id, file_path, symbol])


def _enclosing_symbol(
    repo_path: str | Path | None, file_path: str, start_line: int, end_line: int
) -> str | None:
    """Return the smallest Python def/class that contains [start_line, end_line].

    Non-Python languages return None — we don't have AST support for them yet
    and the caller will use the line-chunk fallback. Chapter V's follow-up
    could wire tree-sitter here for broader language coverage.
    """
    if not repo_path or not file_path or start_line <= 0 or end_line <= 0:
        return None
    if not file_path.endswith(".py"):
        return None

    full = Path(repo_path) / file_path
    try:
        source = full.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    best: tuple[str, int] | None = None  # (name, size)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        node_end = getattr(node, "end_lineno", None) or node.lineno
        if node.lineno <= start_line and node_end >= end_line:
            size = node_end - node.lineno
            if best is None or size < best[1]:
                best = (node.name, size)
    return best[0] if best else None


# ── Trivy ───────────────────────────────────────────────────────────────────


def trivy_fingerprint(raw: dict[str, Any]) -> str:
    """`engine | manifest_path | pkg_name | vuln_id`.

    Independent of InstalledVersion so a cycle bump-still-vulnerable-bump
    counts as the same bug. The `FixedVersion` isn't in the hash either —
    an upstream patch release doesn't change the identity of the CVE.
    """
    return _digest([
        "trivy",
        raw.get("_target") or "",
        raw.get("PkgName") or "",
        raw.get("VulnerabilityID") or "",
    ])


# ── Gitleaks ────────────────────────────────────────────────────────────────


def gitleaks_fingerprint(raw: dict[str, Any]) -> str:
    """`engine | file_path | rule_id | masked_match`.

    Gitleaks' own `Fingerprint` field includes the commit SHA in history
    scans and omits it with --no-git, so it is unreliable for our two-pass
    classifier (see app/engines/gitleaks.py:_fingerprint for the longer
    note). We use the match literal — masked before it ever gets stored —
    which is stable and uniquely identifies the leak within the repo.
    """
    return _digest([
        "gitleaks",
        raw.get("File") or "",
        raw.get("RuleID") or "",
        raw.get("Match") or "",
    ])
