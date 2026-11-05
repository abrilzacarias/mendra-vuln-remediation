"""Function-level SAST corpus (SecCodePLT): load the frame, materialize a
case's module into a workspace, build the known_finding, and draw the sample
and pilot (plan B4/B5/B7).

Unlike the SCA corpus there is no repository and no git: each case already
carries the complete vulnerable and reference modules as text (import_seccodeplt,
plan B2). prepare_fn writes the vulnerable module to module.py and builds a venv
with the case's declared third-party dependencies (D14) so the executor can
import and run it. The module's own tests execute untrusted dataset code and run
network-isolated in the container (D16), never here and never in this module.
"""

from __future__ import annotations

import ast
import json
import random
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.models.finding import Finding, FindingEngine, FindingSeverity

from .manifest import CORPUS_DIR
from .prepare import (
    ENV_SPEC_FILE,
    _fence_pytest_config,
    _install,
    env_spec,
    venv_dir,
    workspace_dir,
)

FN_DIR = CORPUS_DIR / "fn"
MODULE_FILENAME = "module.py"
# The known_finding carries a neutral rule id: eval-v2 saw "eval.oracle-detection"
# push the model into abstaining over an eval() the code never called, so the id
# must not itself describe a weakness.
ORACLE_RULE_ID = "known-finding"
CWE_NAMES: dict[str, str] = json.loads((CORPUS_DIR / "cwe_names.json").read_text(encoding="utf-8"))["names"]
# D14/D15: the declared deps resolve as of the pinned SecCodePLT revision date
# (2024-10-16), so the environment is reproducible without a per-case PyPI
# lookup — SecCodePLT has no project commit or fixed_version to date it by.
SECCODEPLT_CUTOFF = datetime(2024, 10, 16, tzinfo=UTC)

_SCHEMA: dict[str, type] = {
    "id": str, "cwe": str, "language": str, "function_name": str,
    "vulnerable_module": str, "patched_module": str, "testcases": str,
}


# ── corpus ────────────────────────────────────────────────────────────────────


def fn_corpus_path(which: str = "frame") -> Path:
    """frame.jsonl is the eligible population; sample.jsonl and pilot.jsonl are
    drawn from the cases that pass the census (plan B5)."""
    return FN_DIR / f"{which}.jsonl"


def load_fn_cases(which: str = "frame") -> list[dict[str, Any]]:
    """Read and validate a corpus file. The corpus is a system boundary:
    a malformed line aborts the run instead of silently shrinking the sample."""
    path = fn_corpus_path(which)
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        where = f"{path.name}:{lineno}"
        try:
            case = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{where}: invalid JSON: {exc}") from exc
        _validate_fn_case(case, where)
        if case["id"] in seen:
            raise ValueError(f"{where}: duplicate id {case['id']!r}")
        seen.add(case["id"])
        cases.append(case)
    return cases


def _validate_fn_case(case: Any, where: str) -> None:
    if not isinstance(case, dict):
        raise ValueError(f"{where}: case must be a JSON object")
    for key, typ in _SCHEMA.items():
        if not isinstance(case.get(key), typ) or case.get(key) == "":
            raise ValueError(f"{where}: field {key!r} missing or not a non-empty {typ.__name__}")
    start, end = case.get("target_start_line"), case.get("target_end_line")
    if not (isinstance(start, int) and isinstance(end, int) and 1 <= start <= end):
        raise ValueError(f"{where}: target needs 1 <= target_start_line <= target_end_line")
    deps = case.get("install_requires", [])
    if not (isinstance(deps, list) and all(isinstance(d, str) and d for d in deps)):
        raise ValueError(f"{where}: install_requires must be a list of non-empty strings")
    if case["language"] != "python":
        raise ValueError(f"{where}: only python is supported, got {case['language']!r}")


def oracle_finding(case: dict[str, Any]) -> Finding:
    """The known_finding condition: what a Semgrep rule would hand over and no
    more — the target unit's location, the CWE and its MITRE name, a neutral
    message. No advisory text, because a rule would not carry it either."""
    cwe = case["cwe"]
    name = CWE_NAMES.get(cwe)
    return Finding(
        scan_run_id="eval", repository_id="eval", engine=FindingEngine.semgrep,
        rule_id=ORACLE_RULE_ID, cwe_id=cwe, cwe_name=name, severity=FindingSeverity.high,
        message=f"{cwe} ({name}) reported in this code unit.",
        file_path=MODULE_FILENAME, start_line=case["target_start_line"],
        end_line=case["target_end_line"], language="python", raw_output={},
        fingerprint=f"oracle:{case['id']}",
    )


# ── workspace ─────────────────────────────────────────────────────────────────


def module_path(case_id: str) -> Path:
    return workspace_dir(case_id) / MODULE_FILENAME


def fn_python(case_id: str) -> Path:
    """The venv interpreter the executor runs the module with — prepare_fn built
    it with the case's declared deps."""
    return venv_dir(workspace_dir(case_id)) / "bin" / "python"


def prepare_fn(case: dict[str, Any]) -> None:
    """Write the vulnerable module to module.py and build its venv. The module
    is self-contained (import_seccodeplt assembled setup + function); only the
    declared third-party deps (D14) need installing. Needs the network, so it
    runs in the census container, never alongside the test execution."""
    _fence_pytest_config()
    root = workspace_dir(case["id"])
    root.mkdir(parents=True, exist_ok=True)
    (root / MODULE_FILENAME).write_text(case["vulnerable_module"], encoding="utf-8", newline="\n")
    spec = env_spec(SECCODEPLT_CUTOFF, "SecCodePLT revision 62efb6f")
    (root / ENV_SPEC_FILE).write_text(json.dumps(spec), encoding="utf-8")
    deps = case.get("install_requires", [])
    install_cmds = [f"uv pip install -q {' '.join(deps)}"] if deps else []
    _install(root, install_cmds, spec)


# ── oracle (plan D6/D13) ──────────────────────────────────────────────────────


def oracle_summary(result: dict[str, Any]) -> dict[str, Any]:
    """A serializable [passed, total] per kind, or the build error."""
    if result.get("error"):
        return {"error": result["error"]}
    return {k: [result[k]["passed"], result[k]["total"]] for k in ("capability", "safety")}


def oracle_reasons(vuln: dict[str, Any], patched: dict[str, Any]) -> list[str]:
    """D13: the dataset's own tests must attest the fix — some safety test fails
    on the vulnerable version, everything passes on the patched one, and
    capability holds on both. An empty list means the oracle is valid; a
    non-empty one is why the census drops the case at the oracle stage."""
    if vuln.get("error"):
        return [f"vulnerable module does not run the tests: {vuln['error']}"]
    if patched.get("error"):
        return [f"patched module does not run the tests: {patched['error']}"]
    reasons = []
    if vuln["safety"]["total"] == 0:
        reasons.append("no safety test to attest the fix")
    if vuln["capability"]["passed"] != vuln["capability"]["total"]:
        reasons.append("capability fails on the vulnerable version")
    if vuln["safety"]["total"] and vuln["safety"]["passed"] == vuln["safety"]["total"]:
        reasons.append("no safety test fails on the vulnerable version")
    if patched["capability"]["passed"] != patched["capability"]["total"]:
        reasons.append("capability fails on the patched version")
    if patched["safety"]["passed"] != patched["safety"]["total"]:
        reasons.append("safety fails on the patched version")
    return reasons


def is_adequate(result: dict[str, Any]) -> bool:
    """D13 for a candidate patch: every capability and safety test passes on the
    module the model produced (the attack stops working, the function still works)."""
    return (not result.get("error")
            and result["capability"]["passed"] == result["capability"]["total"]
            and result["safety"]["passed"] == result["safety"]["total"])


def behavior_examples(case: dict[str, Any], limit: int = 12) -> str:
    """Valid input→output pairs drawn from the case's *capability* tests: the
    behavior the fix must preserve. This stands in for the repo's own test suite
    a developer would read (RF-VAL-01). The *safety* tests are never surfaced to
    the model — they are the blind adequacy oracle (D13). Parsed with ast, never
    executed (D16). Returns "" when no capability pair parses as a literal.

    The limit covers the whole capability set (they are short): showing only the
    first few let the model allow-list just the inputs it saw and reject the rest
    (e.g. an allow-list of hash algorithms that omitted blake2s → capability 6/7)."""
    fn = case.get("function_name", "the function")
    try:
        tree = ast.parse(case.get("testcases", ""))
    except SyntaxError:
        return ""
    elts: list[ast.expr] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)):
            continue
        for key, val in zip(node.value.keys, node.value.values):
            if isinstance(key, ast.Constant) and key.value == "capability" and isinstance(val, ast.List):
                elts = val.elts
    lines: list[str] = []
    for elt in elts[:limit]:
        # Each case is (kwargs, expected). The input is shown as a valid call so
        # the model sees which inputs must keep working; the expected value is
        # appended only when it is itself a literal. Cases whose expected value
        # is computed (e.g. hmac.new(...).digest()) still contribute their call —
        # the earlier literal-only parse dropped them, starving the model of the
        # valid inputs (e.g. that blake2s is an allowed algorithm).
        if not (isinstance(elt, ast.Tuple) and elt.elts):
            continue
        try:
            kwargs = ast.literal_eval(elt.elts[0])
        except (ValueError, SyntaxError, TypeError):
            continue
        if not isinstance(kwargs, dict):
            continue
        expected = elt.elts[1] if len(elt.elts) >= 2 else None
        if isinstance(expected, ast.Name) and expected.id.endswith(("Error", "Exception")):
            continue  # a rejection test (expects an exception) is not valid behavior to preserve
        args = ", ".join(f"{k}={_short(v)}" for k, v in kwargs.items())
        call = f"    {fn}({args})"
        if expected is not None:
            try:
                call += f" == {_short(ast.literal_eval(expected))}"
            except (ValueError, SyntaxError, TypeError):
                pass
        lines.append(call)
    return "\n".join(lines)


def _short(value: Any, width: int = 120) -> str:
    r = repr(value)
    return r if len(r) <= width else r[:width] + "…"


# ── Semgrep detection (plan D11) ──────────────────────────────────────────────


def norm_cwe(cwe: str | None) -> str:
    m = re.search(r"\d+", cwe or "")
    return f"CWE-{int(m.group())}" if m else ""


def unit_overlaps(finding: Finding, start_line: int, end_line: int,
                  file_path: str = MODULE_FILENAME) -> bool:
    return finding.file_path == file_path and not (
        finding.end_line < start_line or finding.start_line > end_line)


def run_detection(root: Path, out_path: Path) -> list[Finding]:
    """Semgrep (frozen ruleset via SEMGREP_RULES) over the workspace, which holds
    only the pristine vulnerable module.py. Executes the CLI, so it belongs in
    the container; the raw output is kept for the record."""
    from app.engines import semgrep as semgrep_engine

    raw = semgrep_engine.run_semgrep(root, include_path=MODULE_FILENAME)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(raw), encoding="utf-8")
    return [semgrep_engine.parse_finding(r, "eval", "eval", repo_path=root) for r in raw]


def detection_record(findings: list[Finding], case: dict[str, Any]) -> tuple[dict[str, Any], list[Finding]]:
    """D11 (relaxed): a production hit is ANY Semgrep finding whose lines overlap
    the target unit — Semgrep flagged the vulnerable location with a security
    rule, which is a real detection even if its CWE id differs from SecCodePLT's
    label (e.g. a subprocess rule tags CWE-78 on a CWE-77 case). The exact-CWE
    match is kept as a stricter sub-metric. An exact-CWE finding drives the
    pipeline when present, else the first overlapping one; records all overlapping
    findings and never filters."""
    start, end = case["target_start_line"], case["target_end_line"]
    overlapping = sorted((f for f in findings if unit_overlaps(f, start, end)),
                         key=lambda f: (f.start_line, f.rule_id))
    exact = [f for f in overlapping if norm_cwe(f.cwe_id) == norm_cwe(case["cwe"])]
    record = {
        "findings_module": len(findings),
        "overlapping_unit": [{"rule_id": f.rule_id, "cwe": f.cwe_id, "lines": [f.start_line, f.end_line]}
                             for f in overlapping],
        "matching_cwe": sorted({f.rule_id for f in exact}),
        "detected": bool(overlapping),
        "detected_exact_cwe": bool(exact),
    }
    return record, (exact or overlapping)


# ── sample draw (plan B5) ─────────────────────────────────────────────────────


def draw_sample_and_pilot(
    passing_ids: list[str], n_sample: int = 50, n_pilot: int = 10, seed: int = 42,
) -> tuple[list[str], list[str]]:
    """D9/D10: the sample is Random(seed).sample of the census-passing ids; the
    pilot is Random(seed).sample of what the sample left behind — disjoint by
    construction. Fewer passing cases than asked for draws them all."""
    ids = sorted(passing_ids)
    sample = random.Random(seed).sample(ids, min(n_sample, len(ids)))
    remaining = [i for i in ids if i not in set(sample)]
    pilot = random.Random(seed).sample(remaining, min(n_pilot, len(remaining)))
    return sorted(sample), sorted(pilot)
