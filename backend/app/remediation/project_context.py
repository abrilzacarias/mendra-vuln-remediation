"""RF-LLM-01 — structural context taken from the analyzed repository itself.

A second context source next to rag.py, under the same rule: deterministic,
no embeddings. Everything comes from parsing the code (`ast`) and from the
clone's git history, so the same repository state and finding always yield the
same block, nothing needs VRAM, and nothing leaves the machine.

Three extractors, assembled in this priority order under a token budget:
  call_sites  how the project already performs the finding's operation
              elsewhere (curated CWE → safe-API map in cwe_apis.json)
  prior_fix   the smallest past commit whose message names the same weakness
  signatures  def/class signatures (+ first docstring line) of the finding's
              module and of the other modules in its package
Call sites go first because they show constructs the project already uses,
which is what invariant 5 (no new dependencies) needs most.

Only safe uses of an API are offered as call sites (`safe_when` in
cwe_apis.json): showing the model another copy of the vulnerable pattern from
elsewhere in the repo would teach it the bug.

Python only. An extractor that fails or finds nothing is left out and its
status lands in the report, which the worker persists with the invocation.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import textwrap
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

import structlog

from app.models.finding import Finding
from app.remediation.context import TargetUnit
from app.remediation.tokens import count_tokens

log = structlog.get_logger()

_APIS_PATH = Path(__file__).parent / "cwe_apis.json"
_PROMPT_PATH = Path(__file__).parent / "project_context_prompt.txt"

PRIORITY = ("call_sites", "prior_fix", "signatures")

_SKIP_DIRS = {
    "node_modules", "__pycache__", "site-packages", "venv", "env", "build", "dist",
}
_MAX_FILES = 5000
_MAX_FILE_BYTES = 512_000
_MAX_CALL_SITES = 3
_MAX_CALL_SITE_LINES = 8
_MAX_SIGNATURE_CHARS = 200
_MAX_FIX_COMMITS = 200
_MAX_FIX_DIFF_LINES = 120
_GIT_TIMEOUT_SECONDS = 30


@dataclass
class ProjectContext:
    text: str
    report: dict[str, Any] = field(default_factory=dict)


def build_project_context(
    finding: Finding, repo_root: str | Path, unit: TargetUnit, budget_tokens: int
) -> ProjectContext:
    root = Path(repo_root)
    cwe = (finding.cwe_id or "").upper()
    if (finding.language or "").lower() not in ("python", "py"):
        log.info("project_context.unsupported_language", language=finding.language)
        return ProjectContext("", {
            "budget": budget_tokens, "tokens": 0,
            "extractors": {name: {"status": "unsupported", "reason": f"language {finding.language!r}"}
                           for name in PRIORITY},
        })

    spec = _load_apis().get(cwe)
    module = PurePosixPath(finding.file_path.replace("\\", "/")).as_posix()
    extractors = {
        "call_sites": lambda: _call_sites(root, module, unit, spec),
        "prior_fix": lambda: _prior_fix(root, cwe, spec),
        "signatures": lambda: _signatures(root, module, unit),
    }

    offered: dict[str, list[str]] = {}
    statuses: dict[str, dict[str, Any]] = {}
    for name in PRIORITY:
        try:
            items, reason = extractors[name]()
        except Exception as exc:
            log.warning("project_context.extractor_failed", extractor=name, error=str(exc))
            statuses[name] = {"status": "error", "reason": str(exc)[:300]}
            continue
        if items:
            offered[name] = items
            statuses[name] = {"status": "ok", "offered": len(items)}
        else:
            log.info("project_context.extractor_empty", extractor=name, reason=reason)
            statuses[name] = {"status": "skipped" if reason.startswith("skipped") else "empty",
                              "reason": reason}

    headers = _section_headers(cwe, spec)
    kept = _fit_budget(offered, headers, budget_tokens)
    for name, items in offered.items():
        statuses[name]["kept"] = len(kept.get(name, []))
        statuses[name]["truncated"] = len(kept.get(name, [])) < len(items)

    text = _render(kept, headers)
    return ProjectContext(text, {
        "budget": budget_tokens, "tokens": count_tokens(text), "extractors": statuses,
    })


# ── budget + rendering ───────────────────────────────────────────────────────


def _fit_budget(
    offered: dict[str, list[str]], headers: dict[str, str], budget: int
) -> dict[str, list[str]]:
    """Greedy in priority order, whole items only. The first item of a section
    that does not fit closes that section; lower-priority sections still get
    the remaining room. The full rendered block is re-counted at every step
    (tokenization is not additive across item boundaries)."""
    kept: dict[str, list[str]] = {}
    for name in PRIORITY:
        for item in offered.get(name, []):
            trial = {**kept, name: [*kept.get(name, []), item]}
            if count_tokens(_render(trial, headers)) > budget:
                break
            kept = trial
    return kept


def _render(kept: dict[str, list[str]], headers: dict[str, str]) -> str:
    sections = [
        headers[name] + "\n" + "\n".join(kept[name])
        for name in PRIORITY if kept.get(name)
    ]
    if not sections:
        return ""
    return headers["outer"] + "\n\n" + "\n\n".join(sections)


def _section_headers(cwe: str, spec: dict[str, Any] | None) -> dict[str, str]:
    category = (spec or {}).get("category") or "this operation"
    return {
        name: text.format(category=category, cwe=cwe or "this weakness")
        for name, text in _load_prompt_sections().items()
    }


@lru_cache(maxsize=1)
def _load_prompt_sections() -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in _PROMPT_PATH.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"\[(\w+)\]", line.strip())
        if m:
            current = m.group(1)
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


@lru_cache(maxsize=1)
def _load_apis() -> dict[str, dict[str, Any]]:
    return json.loads(_APIS_PATH.read_text(encoding="utf-8"))


# ── source walking ───────────────────────────────────────────────────────────


def _python_files(root: Path) -> list[str]:
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for name in filenames:
            if name.endswith(".py"):
                found.append(name if rel_dir == "." else f"{rel_dir}/{name}")
    return sorted(found)[:_MAX_FILES]


def _load(root: Path, rel: str) -> tuple[list[str], ast.Module] | None:
    path = root / rel
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size > _MAX_FILE_BYTES:
        return None
    return _parse(str(path), st.st_mtime_ns, st.st_size)


@lru_cache(maxsize=2048)
def _parse(path: str, mtime_ns: int, size: int) -> tuple[list[str], ast.Module] | None:
    # mtime_ns + size in the key: the eval harness patches files in place
    # between cases, so a path alone would serve a stale tree.
    source = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        return source.splitlines(), ast.parse(source)
    except SyntaxError:
        return None


def _is_test_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    return (
        any(part in ("test", "tests", "testing") for part in p.parts[:-1])
        or p.name.startswith("test_") or p.name.endswith("_test.py") or p.name == "conftest.py"
    )


def _inside_unit(rel: str, module: str, start: int, end: int, unit: TargetUnit) -> bool:
    return rel == module and start <= unit.end_line and end >= unit.start_line


# ── extractor: signatures ────────────────────────────────────────────────────


def _signatures(root: Path, module: str, unit: TargetUnit) -> tuple[list[str], str]:
    package = PurePosixPath(module).parent.as_posix()
    siblings = [
        rel for rel in _python_files(root)
        if PurePosixPath(rel).parent.as_posix() == package and rel != module
    ]
    items: list[str] = []
    for rel in [module, *siblings]:
        loaded = _load(root, rel)
        if loaded is None:
            continue
        lines = []
        for node in loaded[1].body:
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                continue
            if _inside_unit(rel, module, node.lineno, node.end_lineno or node.lineno, unit):
                continue
            lines.append(_signature(node))
            if isinstance(node, ast.ClassDef):
                lines.extend(
                    "    " + _signature(child) for child in node.body
                    if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef)
                    and not _inside_unit(rel, module, child.lineno, child.end_lineno or child.lineno, unit)
                )
        if lines:
            # The path header rides on the file's first item so whole-item
            # truncation never leaves signatures without their file.
            items.append(f"# {rel}\n{lines[0]}")
            items.extend(lines[1:])
    return items, "" if items else "no other definitions in the module or package"


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> str:
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(ast.unparse(b) for b in [*node.bases, *node.keywords])
        head = f"class {node.name}({bases})" if bases else f"class {node.name}"
    else:
        kw = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
        head = f"{kw} {node.name}({ast.unparse(node.args)})"
        if node.returns is not None:
            head += f" -> {ast.unparse(node.returns)}"
    if len(head) > _MAX_SIGNATURE_CHARS:
        head = head[:_MAX_SIGNATURE_CHARS] + "…"
    doc = (ast.get_docstring(node) or "").strip()
    return f"{head}  # {doc.splitlines()[0].strip()}" if doc else head


# ── extractor: call sites ────────────────────────────────────────────────────


def _call_sites(
    root: Path, module: str, unit: TargetUnit, spec: dict[str, Any] | None
) -> tuple[list[str], str]:
    if spec is None:
        return [], "CWE not in cwe_apis.json"
    patterns = spec.get("calls") or []
    if not patterns:
        return [], "no APIs curated for this CWE"
    rules = spec.get("safe_when") or {}

    candidates: list[tuple[int, int, str, int, str]] = []
    for rel in _python_files(root):
        if _is_test_path(rel):
            continue
        loaded = _load(root, rel)
        if loaded is None:
            continue
        lines, tree = loaded
        aliases = _import_aliases(tree)
        for stmt in ast.walk(tree):
            if not isinstance(stmt, ast.stmt):
                continue
            start, end, scope = _statement_span(stmt)
            if end - start + 1 > _MAX_CALL_SITE_LINES or _inside_unit(rel, module, start, end, unit):
                continue
            if not any(
                isinstance(n, ast.Call) and _matches(n, aliases, patterns) and _is_safe(n, rules)
                for part in scope for n in ast.walk(part)
            ):
                continue
            snippet = textwrap.dedent("\n".join(lines[start - 1:end])).rstrip()
            candidates.append((end - start + 1, len(snippet), rel, start, snippet))

    items: list[str] = []
    seen: set[str] = set()
    for _, _, rel, start, snippet in sorted(candidates):
        if snippet in seen:
            continue
        seen.add(snippet)
        items.append(f"{rel}:{start}\n```python\n{snippet}\n```")
        if len(items) == _MAX_CALL_SITES:
            break
    return items, "" if items else "no safe use of the curated APIs outside the target unit"


def _statement_span(stmt: ast.stmt) -> tuple[int, int, list[ast.AST]]:
    """Lines to show for a statement and the sub-nodes to search for calls.
    A compound statement contributes only its header (`with open(p) as f:`),
    never its body — the body's own statements are visited on their own."""
    body = getattr(stmt, "body", None)
    if not isinstance(body, list) or not body:
        return stmt.lineno, stmt.end_lineno or stmt.lineno, [stmt]
    decorators = getattr(stmt, "decorator_list", [])
    start = min([stmt.lineno, *(d.lineno for d in decorators)])
    end = max(start, body[0].lineno - 1)
    scope = [
        node for name, value in ast.iter_fields(stmt)
        if name not in ("body", "orelse", "finalbody", "handlers", "cases")
        for node in (value if isinstance(value, list) else [value])
        if isinstance(node, ast.AST)
    ]
    return start, end, scope


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    head = a.name.split(".")[0]
                    aliases[head] = head
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return "?"


def _matches(call: ast.Call, aliases: dict[str, str], patterns: list[str]) -> bool:
    head, _, rest = _dotted(call.func).partition(".")
    resolved = aliases.get(head, head) + (f".{rest}" if rest else "")
    return any(resolved == p or resolved.endswith(f".{p}") for p in patterns)


def _is_safe(call: ast.Call, rules: dict[str, Any]) -> bool:
    if len(call.args) < rules.get("min_args", 0):
        return False
    if rules.get("arg0_static") and call.args and _is_dynamic_string(call.args[0]):
        return False
    for kw in call.keywords:
        if kw.arg in rules.get("forbid_true_kwargs", []) and not (
            isinstance(kw.value, ast.Constant) and not kw.value.value
        ):
            return False
    present = {kw.arg for kw in call.keywords}
    return all(k in present for k in rules.get("require_kwargs", []))


def _is_dynamic_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return True
    return (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


# ── extractor: prior fix from git history ────────────────────────────────────


def _prior_fix(root: Path, cwe: str, spec: dict[str, Any] | None) -> tuple[list[str], str]:
    if spec and spec.get("history_excluded"):
        return [], f"skipped: {spec['history_excluded']}"
    if not cwe:
        return [], "finding has no CWE"
    if not (root / ".git").exists():
        return [], "not a git repository"

    num = cwe.split("-", 1)[-1]
    keywords = [rf"cwe[- ]?{num}([^0-9]|$)", *((spec or {}).get("fix_keywords") or [])]
    out = _git(root, [
        "log", "--all", "--no-merges", "-i", "-E", "--format=@@%H",
        "--numstat", f"--max-count={_MAX_FIX_COMMITS}",
        *(f"--grep={k}" for k in keywords), "--", "*.py",
    ])

    best: tuple[int, str, list[str]] | None = None
    sha, paths, changed = "", [], 0
    for line in [*out.splitlines(), "@@"]:
        if line.startswith("@@"):
            if sha and paths and 0 < changed <= _MAX_FIX_DIFF_LINES:
                if best is None or (changed, sha) < best[:2]:
                    best = (changed, sha, paths)
            sha, paths, changed = line[2:], [], 0
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or parts[0] == "-" or _is_test_path(parts[2]):
            continue
        paths.append(parts[2])
        changed += int(parts[0]) + int(parts[1])

    if best is None:
        return [], "no commit message names this weakness"
    _, sha, paths = best
    subject = _git(root, ["show", "-s", "--format=%s", sha]).strip()
    diff = _git(root, ["show", "--format=", "--unified=2", "--no-color", sha, "--", *paths])
    diff = "\n".join(line for line in diff.splitlines() if not line.startswith("index ")).strip()
    return [f"commit {sha[:12]}: {subject}\n```diff\n{diff}\n```"], ""


def _git(root: Path, args: list[str]) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=off", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=_GIT_TIMEOUT_SECONDS, check=True,
    )
    return result.stdout
