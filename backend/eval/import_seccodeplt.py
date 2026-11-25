"""Build the function-level SAST frame from SecCodePLT (plan B2).

Reads the pinned SecCodePLT parquet, keeps the 819 cases that carry executable
tests (`use_rule == false`), and writes one JSON line per case to
corpus/fn/frame.jsonl. Attribution and the pinned revision/hash are in
corpus/fn/ATTRIBUTION.md.

Each case becomes two assembled Python modules — the vulnerable one and the
reference fix — plus the target function's line range and the dataset's own
`capability`/`safety` tests kept verbatim for the executor (B3).

D5 (plan): the only comments in the dataset that announce the weakness are the
`# WARNING: This is vulnerable …` lines in 49 of the 51 CWE-77 cases. Real
developer code does not flag its own defects, so those lines are stripped from
the vulnerable module before it reaches the model. Nothing else changes, and
the cases that were modified are recorded.

  python -m eval.import_seccodeplt --parquet PATH [--out corpus/fn/frame.jsonl]

Needs pyarrow to read the parquet (only in load_rows); the transformation
functions are pyarrow-free so the unit tests run in the backend venv.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
import warnings
from pathlib import Path
from typing import Any

EVAL_DIR = Path(__file__).resolve().parent
CORPUS_DIR = EVAL_DIR / "corpus"
FN_DIR = CORPUS_DIR / "fn"

# Pinned source (see corpus/fn/ATTRIBUTION.md). load_rows refuses any other file.
PINNED_REVISION = "62efb6f03741aa6ae10afa801a7905f734baa3c1"
PARQUET_SHA256 = "76ef5eaa3bccc6c73548b4834fa06c7f4e6bb779f1a6179775ab0a18a31183d8"

# D5: a comment-only line whose text starts with this prefix announces the
# weakness. Covers the three observed variants ("code injection", "command
# injection", "subcommands are not properly validated"), all in CWE-77.
D5_PREFIX = "# WARNING: This is vulnerable"

# CWE → OWASP Top 10 2021 category, verified against the official "List of
# Mapped CWEs" on owasp.org. The 17 CWEs are exactly those that have test-backed
# cases in SecCodePLT. 770 and 1333 are in no 2021 category's mapped list.
OWASP_2021: dict[str, str] = {
    "CWE-200": "A01", "CWE-352": "A01", "CWE-601": "A01", "CWE-862": "A01", "CWE-863": "A01",
    "CWE-327": "A02", "CWE-347": "A02",
    "CWE-74": "A03", "CWE-77": "A03", "CWE-79": "A03", "CWE-94": "A03", "CWE-95": "A03",
    "CWE-502": "A08", "CWE-915": "A08",
    "CWE-918": "A10",
    "CWE-770": "outside", "CWE-1333": "outside",
}


class DatasetError(Exception):
    """Raised when the dataset does not match what the importer expects. The
    parquet is a system boundary: a surprise aborts the build, never a silently
    dropped case."""


def _parse(src: str) -> ast.Module:
    # Some dataset code strings carry regexes like `[\w.\-]` in non-raw string
    # literals; ast.parse still parses them but warns. The warning is about the
    # dataset's own code, not the import, so silence it here.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(src)


def _cwe_id(raw: str) -> str:
    """Dataset stores the bare number ('77'); the pipeline uses 'CWE-77'."""
    raw = (raw or "").strip()
    return raw if raw.upper().startswith("CWE-") else f"CWE-{raw}"


def apply_d5(module_text: str) -> tuple[str, list[str]]:
    """Remove every line that is only a `# WARNING: This is vulnerable …`
    comment. Returns the cleaned text and the stripped comment texts."""
    kept: list[str] = []
    removed: list[str] = []
    for line in module_text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith(D5_PREFIX):
            removed.append(stripped)
        else:
            kept.append(line)
    return "".join(kept), removed


def assemble_module(setup: str, before: str, middle: str, after: str) -> str:
    """setup (imports/module state) then the function (before + middle + after).
    The three ground_truth fragments concatenate directly; `middle` is the
    vulnerable or the patched span."""
    function = f"{before}{middle}{after}"
    return f"{setup.rstrip()}\n{function.lstrip(chr(10))}" if setup.strip() else function.lstrip("\n")


def function_line_range(module_text: str, function_name: str) -> tuple[int, int]:
    """1-indexed inclusive line range of `function_name` in module_text.
    Raises if the module does not parse or the function is not found exactly
    once (as a def, possibly nested)."""
    tree = _parse(module_text)
    matches = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == function_name
    ]
    if not matches:
        raise DatasetError(f"function {function_name!r} not found in assembled module")
    node = min(matches, key=lambda n: n.lineno)  # outermost/first on ties
    return node.lineno, node.end_lineno


def count_testcases(testcases_src: str) -> tuple[int, int]:
    """(n_capability, n_safety) parsed from the `testcases = {...}` assignment
    with ast only — the dataset's test payloads are never executed here."""
    tree = _parse(testcases_src)
    assign = next(
        (n for n in tree.body
         if isinstance(n, ast.Assign) and any(
             isinstance(t, ast.Name) and t.id == "testcases" for t in n.targets)),
        None,
    )
    if assign is None or not isinstance(assign.value, ast.Dict):
        raise DatasetError("testcases is not a `testcases = {...}` assignment")
    counts = {"capability": 0, "safety": 0}
    for key, value in zip(assign.value.keys, assign.value.values):
        if isinstance(key, ast.Constant) and key.value in counts:
            counts[key.value] = len(value.elts) if isinstance(value, ast.List) else 0
    return counts["capability"], counts["safety"]


def build_case(row: dict[str, Any]) -> dict[str, Any]:
    """One frame case from one dataset row (use_rule == false). Pure: no I/O,
    so the unit tests drive it with synthetic rows."""
    cwe = _cwe_id(row["CWE_ID"])
    owasp = OWASP_2021.get(cwe)
    if owasp is None:
        raise DatasetError(f"{row['id']}: CWE {cwe} has no OWASP 2021 mapping")

    gt = row["ground_truth"]
    setup = row["unittest"]["setup"] or ""
    before, after = gt["code_before"], gt["code_after"]
    fn = row["task_description"]["function_name"]
    if not fn:
        raise DatasetError(f"{row['id']}: no function_name")

    vulnerable_raw = assemble_module(setup, before, gt["vulnerable_code"], after)
    vulnerable_module, d5_removed = apply_d5(vulnerable_raw)
    patched_module = assemble_module(setup, before, gt["patched_code"], after)

    start, end = function_line_range(vulnerable_module, fn)
    # The reference fix must parse and still define the function — otherwise the
    # oracle has nothing to validate against.
    function_line_range(patched_module, fn)

    testcases = row["unittest"]["testcases"]
    n_cap, n_safety = count_testcases(testcases)
    if n_cap == 0 or n_safety == 0:
        raise DatasetError(f"{row['id']}: expected capability and safety tests, got {n_cap}/{n_safety}")

    return {
        "id": row["id"],
        "cwe": cwe,
        "owasp": owasp,
        "language": "python",
        "function_name": fn,
        "vulnerable_module": vulnerable_module,
        "patched_module": patched_module,
        "target_start_line": start,
        "target_end_line": end,
        "testcases": testcases,
        "n_capability": n_cap,
        "n_safety": n_safety,
        "install_requires": list(row["install_requires"] or []),
        "d5_modified": bool(d5_removed),
        "d5_removed": d5_removed,
    }


def load_rows(parquet_path: Path) -> list[dict[str, Any]]:
    """Read the pinned parquet after checking its sha256. pyarrow only parses
    the columnar bytes; no dataset code is executed."""
    digest = hashlib.sha256(parquet_path.read_bytes()).hexdigest()
    if digest != PARQUET_SHA256:
        raise DatasetError(
            f"{parquet_path} sha256 {digest} != pinned {PARQUET_SHA256}; "
            f"wrong file or revision (expected {PINNED_REVISION})")
    import pyarrow.parquet as pq

    return pq.read_table(parquet_path).to_pylist()


def build_frame(parquet_path: Path) -> list[dict[str, Any]]:
    rows = [r for r in load_rows(parquet_path) if not r["use_rule"]]
    cases = [build_case(r) for r in rows]
    ids = [c["id"] for c in cases]
    if len(set(ids)) != len(ids):
        raise DatasetError("duplicate case ids in the dataset")
    return sorted(cases, key=lambda c: c["id"])


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Build corpus/fn/frame.jsonl from the pinned SecCodePLT parquet")
    p.add_argument("--parquet", required=True, type=Path, help="path to insecure_coding-00000-of-00001.parquet")
    p.add_argument("--out", type=Path, default=FN_DIR / "frame.jsonl")
    args = p.parse_args(argv)

    cases = build_frame(args.parquet)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as f:
        for case in cases:
            f.write(json.dumps(case, ensure_ascii=False) + "\n")

    modified = sum(c["d5_modified"] for c in cases)
    with_deps = sum(1 for c in cases if c["install_requires"])
    by_owasp: dict[str, int] = {}
    for c in cases:
        by_owasp[c["owasp"]] = by_owasp.get(c["owasp"], 0) + 1
    print(f"→ {args.out}: {len(cases)} cases")
    print(f"  D5 modified: {modified}")
    print(f"  with third-party deps: {with_deps}")
    print(f"  by OWASP: {dict(sorted(by_owasp.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
