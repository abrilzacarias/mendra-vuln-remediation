"""Runner (Paso 2): every incorporated case × condition × repetition becomes
one record in out/runs/<ID>/records_<track>.jsonl. Nothing is averaged or
overwritten on write; the tables are computed later from these.

Conditions (labelled on every record, with the gates that applied):
  production     the engine's own finding drives the pipeline: GATE-01 and,
                 after the patch, the originating rule's re-run (GATE-02)
  known_finding  the remediation module gets the case's vulnerability
                 directly; no rule produced it, so no GATE-01 and no rule
                 re-run — scope check only

Every case ends in exactly one outcome:
  1 pre_model_discard  stopped before the remediation module (not detected,
                       GATE-01, infrastructure after retries)
  2 abstention         the module declined (can_fix=false)
  3 syntax_invalid     proposed, rejected by the syntactic check (VAL-01)
  4 not_adequate       syntactically valid, functional adequacy not met
  5 adequate           syntactically valid and functionally adequate

Adequacy is judged for every syntactically valid patch, whatever RF-VAL-02
decided; it is an oracle, never an input to the decision. The project suite
after the patch is recorded for every proposed patch, and decide() is called
a second time with it as the test signal: the counterfactual of a validation
that used the suite (decide() in production receives tests_pass=None).

SCA is deterministic (no model), so each case × condition runs once and is
recorded three times, marked `deterministic` (D9).

  python -m eval.evaluate run --run-id ID --track sca [--cases ID,ID]
"""

from __future__ import annotations

import argparse
import ast
import json
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.engines import trivy as trivy_engine
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation import llm as llm_module
from app.remediation.context import ContextTooLarge, apply_patch, extract_target_unit
from app.remediation.decision import Decision, DecisionResult, decide
from app.remediation.few_shot import few_shot_block
from app.remediation.gate import filter_findings
from app.remediation.llm import Patch, measure_prompt, propose_patch
from app.remediation.redact import redact_secrets_for_llm
from app.remediation.regression import RegressionResult, _diff_in_scope, check_regression
from app.remediation.sca_bumper import _find_dep_line, propose_sca_bump
from app.remediation.validator import ValidationResult, validate_patch

from .census import load_census, oracle_dir
from .fn_corpus import (
    behavior_examples,
    detection_record,
    fn_python,
    is_adequate,
    load_fn_cases,
    module_path,
    norm_cwe,
    oracle_finding,
    oracle_summary,
    prepare_fn,
    run_detection,
)
from .fn_executor import run_module_tests
from .manifest import run_dir
from .metrics import diff_counts, is_test_path
from .oracle import BASELINE_OK, patched_in_place, run_cmd_rc
from .prepare import _slug, advisory_ids, load_cases, prepare_sca, set_pinned_version, workspace_dir

CONDITIONS = ("production", "known_finding")
# D12: the LLM track repeats twice to measure reproducibility; SCA is
# deterministic (no model) and is recorded three times from one computation.
# fn is 1 rep: best-of-N samples with fixed seeds, so the pipeline is
# deterministic and a second repetition reproduces the first exactly (D12's
# variance check is moot once sampling is seeded). sca stays 3.
REPETITIONS = {"sca": 3, "fn": 1}
OUTCOMES = {1: "pre_model_discard", 2: "abstention", 3: "syntax_invalid", 4: "not_adequate", 5: "adequate"}
INFRA_ATTEMPTS = 3
# RF-LLM-01: the prior ablation (scripts/evaluation sweep) put functional
# adequacy highest at 3 worked examples (62% at n=1 → 78% at n=3); more than
# that lengthened the prompt without helping a 7B. Tuned on the pilot dev set.
FEW_SHOT_N = 3
# can_fix=false the pipeline forced (not the model's choice); never counted as
# an abstention the model declared.
_PIPELINE_FAILURES = {llm_module.TIMEOUT, llm_module.ERROR, llm_module.CONTEXT_OVERFLOW, llm_module.MALFORMED}


class InfrastructureError(RuntimeError):
    """A failure of the machinery (Ollama timeout or error, Semgrep crash),
    retried under D7; if it persists the case becomes outcome 1."""


class Clock:
    """Remediation time starts when the finding enters the module; stages are
    contiguous so they sum to the total."""

    def __init__(self) -> None:
        self.t0 = self.last = time.perf_counter()
        self.stages: dict[str, float] = {}

    def lap(self, stage: str) -> None:
        now = time.perf_counter()
        self.stages[stage] = round(self.stages.get(stage, 0.0) + now - self.last, 3)
        self.last = now

    def total(self) -> float:
        return round(self.last - self.t0, 3)


def discard_category(result: DecisionResult) -> str | None:
    if result.decision != Decision.discard:
        return None
    reason = result.reasons[0]
    if reason.startswith("VAL-01 fail"):
        return "compile"
    if "originating rule" in reason:
        return "rule"
    if "outside scope" in reason:
        return "scope"
    return "confidence"


def records_path(run_id: str, track: str) -> Path:
    return run_dir(run_id) / f"records_{track}.jsonl"


def case_dir(run_id: str, kind: str, case_id: str, condition: str, rep: int = 1) -> Path:
    """artifacts/ (what the module produced) or oracle/ (what the oracles printed)."""
    return run_dir(run_id) / kind / _slug(case_id) / condition / f"r{rep}"


def load_records(run_id: str, track: str) -> list[dict[str, Any]]:
    path = records_path(run_id, track)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _rel(path: Path) -> str:
    """Path relative to the run directory, so a record stays valid wherever
    the run is copied (container, host, docs/results/)."""
    parts = path.as_posix().split("/")
    return "/".join(parts[parts.index("runs") + 2:])


def _write(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return _rel(path)


# ── SCA ─────────────────────────────────────────────────────────────────────


def _matching(vulns: list[dict[str, Any]], case: dict[str, Any]) -> list[dict[str, Any]]:
    ids = advisory_ids(case["id"])
    return [v for v in vulns if {i.upper() for i in (v.get("VulnerabilityID", ""), *(v.get("VendorIDs") or []))} & ids]


def _on_manifest(vulns: list[dict[str, Any]], case: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for v in _matching(vulns, case)
            if v.get("PkgName", "").lower() == case["package"].lower()
            and v.get("_target", "").replace("\\", "/") == case["manifest_path"]]


def _known_finding(case: dict[str, Any], project: Path) -> Finding:
    """The case's vulnerability handed to the module as a scanner would, minus
    the scanner: package, versions, advisory and the manifest line."""
    line = _find_dep_line(project / case["manifest_path"], case["package"], 0)
    lines = (project / case["manifest_path"]).read_text(encoding="utf-8").splitlines()
    lineno = lines.index(line) + 1
    advisory = sorted(advisory_ids(case["id"]))[0]
    return Finding(
        scan_run_id="eval", repository_id="eval", engine=FindingEngine.trivy, rule_id=advisory,
        severity=FindingSeverity.high, message=f"{advisory} in {case['package']} {case['vulnerable_version']}",
        file_path=case["manifest_path"], start_line=lineno, end_line=lineno, language="pip",
        raw_output={"PkgName": case["package"], "InstalledVersion": case["vulnerable_version"],
                    "FixedVersion": case["fixed_version"], "VulnerabilityID": advisory},
        fingerprint=f"known:{case['id']}",
    )


def evaluate_sca(case: dict[str, Any], condition: str, run_id: str, census: dict[str, Any]) -> dict[str, Any]:
    prepare_sca(case)
    project = workspace_dir(case["id"]) / "project"
    manifest = project / case["manifest_path"]
    original = manifest.read_text(encoding="utf-8")
    oracle = case_dir(run_id, "oracle", case["id"], condition)
    artifacts = case_dir(run_id, "artifacts", case["id"], condition)

    try:
        set_pinned_version(manifest, case["package"], case["fixed_version"], current=case["vulnerable_version"])
        ref_added, ref_removed = diff_counts(original, manifest.read_text(encoding="utf-8"))
    finally:
        manifest.write_text(original, encoding="utf-8")
    record: dict[str, Any] = {
        "reference": {"added": ref_added, "removed": ref_removed, "files": 1, "fixed_version": case["fixed_version"]},
        "suite_before": {"rc": census["rc"]["baseline_vulnerable"],
                         "log": _rel(oracle_dir(run_id, case["id"]) / "baseline_project.log")},
        "gates_applied": [],
    }
    clock = Clock()

    if condition == "production":
        raw = trivy_engine.run_trivy(project)
        record["detection_output"] = _write(oracle / "trivy_detection.json", json.dumps(raw))
        vulns = trivy_engine.iter_vulnerabilities(raw)
        hits = _on_manifest(vulns, case)
        clock.lap("detection")
        record["detected"] = bool(hits)
        record["advisory_in_test_paths"] = sorted({v["_target"] for v in _matching(vulns, case)
                                                   if is_test_path(v.get("_target", ""))})
        if not hits:
            return _finish(record, clock, 1, "not_detected: Trivy does not report the advisory on the manifest")
        finding = trivy_engine.parse_finding(hits[0], "eval", "eval", "eval", repo_root=project)
        record["gates_applied"].append("GATE-01")
        if not filter_findings([finding], None):
            return _finish(record, clock, 1, f"gate01: {finding.severity.value} below MEDIUM")
    else:
        finding = _known_finding(case, project)
    record["finding"] = {"rule_id": finding.rule_id, "file_path": finding.file_path, "start_line": finding.start_line,
                         "end_line": finding.end_line, "severity": finding.severity.value,
                         "fixed_version": (finding.raw_output or {}).get("FixedVersion")}

    patch = propose_sca_bump(finding, project)
    clock.lap("remediation")
    record["patch"] = {
        "can_fix": patch.can_fix, "confidence": patch.confidence, "change_summary": patch.change_summary,
        "fixed_code": _write(artifacts / "fixed_code.txt", patch.fixed_code),
        "explanation": _write(artifacts / "explanation.txt", patch.explanation),
        "residual_risk": patch.residual_risk,
    }
    if not patch.can_fix:
        return _finish(record, clock, 2, f"abstention: {patch.residual_risk}")

    start, end = finding.start_line, finding.end_line
    patched = apply_patch(original, patch.fixed_code, start, end)
    added, removed = diff_counts(original, patched)
    record["minimality"] = {"added": added, "removed": removed, "files": 1 if added or removed else 0}

    validation = validate_patch(finding, patch.fixed_code, project, unit_start_line=start, unit_end_line=end)
    record["gates_applied"].append("VAL-01")
    record["validation"] = {"compiles": validation.compiles, "error": validation.error}
    clock.lap("validation")

    if condition == "production":
        regression = check_regression(finding, patch.fixed_code, project, unit_start_line=start, unit_end_line=end)
        record["gates_applied"] += ["GATE-02 rule re-run", "GATE-02 scope"]
    else:
        in_scope, oos = _diff_in_scope(original, patched, start, end, language=finding.language)
        regression = RegressionResult(rule_cleared=None, diff_in_scope=in_scope, out_of_scope_paths=oos)
        record["gates_applied"].append("GATE-02 scope")
    record["regression"] = {"rule_cleared": regression.rule_cleared, "diff_in_scope": regression.diff_in_scope,
                            "out_of_scope": regression.out_of_scope_paths}
    clock.lap("gates")

    decision = decide(patch.confidence, ValidationResult(compiles=validation.compiles, tests_pass=None,
                                                         error=validation.error), regression, None)
    record["gates_applied"].append("RF-VAL-02")
    clock.lap("decision")
    record["decision"] = {"decision": decision.decision.value, "weak_signal": decision.weak_signal,
                          "reasons": decision.reasons, "discard_category": discard_category(decision)}
    record["time_to_decision_s"], record["stage_s"] = clock.total(), clock.stages

    if validation.compiles is False:
        return _finish(record, clock, 3, f"VAL-01: {validation.error}", timed=False)

    # Oracles, off the clock. The bumped package escapes the cutoff: its target
    # version is pinned exactly by the bump and may postdate the case's date.
    pkg = (finding.raw_output or {}).get("PkgName", case["package"])
    with patched_in_place(manifest, patch.fixed_code, start, end):
        suite_rc = run_cmd_rc(case["baseline_test_cmd"], project, log=oracle / "suite_after.log", exempt=(pkg,))
        raw_after = trivy_engine.run_trivy(project)
    cleared = not _on_manifest(trivy_engine.iter_vulnerabilities(raw_after), case)
    suite_ok = suite_rc in BASELINE_OK
    record["suite_after"] = {"rc": suite_rc, "ok": suite_ok, "log": _rel(oracle / "suite_after.log")}
    record["advisory_after"] = {"cleared": cleared, "output": _write(oracle / "trivy_after.json", json.dumps(raw_after))}
    counterfactual = decide(patch.confidence, ValidationResult(compiles=validation.compiles, tests_pass=suite_ok,
                                                               error=validation.error), regression, None)
    record["decision_with_suite"] = {"decision": counterfactual.decision.value, "reasons": counterfactual.reasons}
    adequate = cleared and suite_ok
    cause = None if adequate else "; ".join(
        [*([] if cleared else ["advisory still reported on the bumped manifest"]),
         *([] if suite_ok else [f"suite after the bump exited {suite_rc}"])])
    return _finish(record, clock, 5 if adequate else 4, cause, timed=False)


def _finish(record: dict[str, Any], clock: Clock, outcome: int, cause: str | None, timed: bool = True) -> dict[str, Any]:
    if timed:
        record["time_to_decision_s"], record["stage_s"] = clock.total(), clock.stages
        record.setdefault("decision", {"decision": Decision.discard.value, "weak_signal": None,
                                       "reasons": [cause], "discard_category": "pre_validation"})
    return {**record, "outcome": outcome, "outcome_label": OUTCOMES[outcome], "outcome_cause": cause}


# ── SAST, function-level (fn) ─────────────────────────────────────────────────


@contextmanager
def _llm_capture() -> Iterator[dict[str, Any]]:
    """The exact messages sent to Ollama and the raw text it returned, kept as
    artifacts. Wraps the call rather than re-rendering the prompt, so the
    artifact is what the model saw, byte for byte."""
    seen: dict[str, Any] = {}
    real = llm_module._call_ollama

    def spy(system_prompt: str, user_prompt: str, **kwargs: Any):
        seen.update(system=system_prompt, user=user_prompt,
                    options=llm_module.inference_options(kwargs.get("options_override")))
        result = real(system_prompt, user_prompt, **kwargs)
        seen["raw"] = result.content
        return result

    llm_module._call_ollama = spy
    try:
        yield seen
    finally:
        llm_module._call_ollama = real


def _inadequacy_cause(result: dict[str, Any]) -> str:
    if result.get("error"):
        return f"patched module error: {result['error']}"
    failed = [f"{k} {result[k]['passed']}/{result[k]['total']}"
              for k in ("capability", "safety") if result[k]["passed"] != result[k]["total"]]
    return "tests fail after the patch: " + ", ".join(failed)


# The stdlib roots the system prompt lets a patch import; the splicer adds any
# the patched code references but forgot to import (the 14B writes e.g.
# ipaddress.ip_address(...) but omits `import ipaddress`). Only these roots, so
# the step can never pull in a third-party or unexpected module. `urllib` is left
# out on purpose: it needs an explicit submodule (`import urllib.parse`), which a
# bare `import urllib` would not satisfy.
_STDLIB_IMPORT_ROOTS = (
    "os", "secrets", "hashlib", "hmac", "html", "shlex", "subprocess",
    "re", "base64", "json", "pathlib", "typing", "socket", "ipaddress", "ast",
)


def _ensure_stdlib_imports(code: str) -> str:
    """Prepend `import <root>` for any allowed stdlib root the code references via
    `root.<attr>` but does not import. Deterministic splicer step (RF-SAST-02): a
    patch whose logic is correct must not be discarded for a missing stdlib import
    the system prompt already permits."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code
    imported: set[str] = set()
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module.split(".")[0])
            imported.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used.add(node.value.id)
    missing = [r for r in _STDLIB_IMPORT_ROOTS if r in used and r not in imported]
    return "".join(f"import {r}\n" for r in missing) + code if missing else code


def _surrounding_module(original: str, unit: Any) -> str:
    """The module's top-level DEFINITIONS around the target unit (classes, data,
    helper functions — the ALLOWED_* tables and data classes a fix needs), as
    read-only reference (RF-SAST-02). The unit itself and bare imports are
    dropped: a function-only view hid these definitions, but echoing imports back
    only perturbs the greedy decoder on units that do not need them (CWE-327
    regressed that way). Empty when nothing but imports surrounds the unit."""
    drop = set(range(unit.start_line, unit.end_line + 1))
    try:
        for node in ast.parse(original).body:
            if isinstance(node, ast.Import | ast.ImportFrom):
                drop.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    except SyntaxError:
        pass
    lines = original.splitlines(keepends=True)
    return "".join(ln for i, ln in enumerate(lines, start=1) if i not in drop).strip()


def _static_defect(finding: Finding, patch: Patch, original: str, unit: Any, root: Path) -> str | None:
    """A deterministic compile/scope defect, or None: the patch does not compile,
    cannot be applied, or changes lines outside the unit (GATE-02 scope)."""
    val = validate_patch(finding, patch.fixed_code, root,
                         unit_start_line=unit.start_line, unit_end_line=unit.end_line)
    if val.compiles is False:
        return f"the patched code does not compile: {val.error}"
    try:
        patched = apply_patch(original, patch.fixed_code, unit.start_line, unit.end_line)
    except Exception as exc:
        return f"the patch could not be applied in place: {exc}"
    in_scope, oos = _diff_in_scope(original, patched, unit.start_line, unit.end_line, language="python")
    if not in_scope:
        return f"the change modified code outside the target unit (out-of-scope: {oos})"
    return None


def _runtime_defect(patch: Patch, original: str, unit: Any, case: dict[str, Any], python: str) -> str | None:
    """A runtime/behavior defect surfaced by RUNNING the unit's own tests, or None.
    Reports crashes (e.g. a used-but-unimported stdlib module) and broken valid
    behavior (RF-VAL-01 — capability). The safety tests are NEVER read here, so
    the adequacy oracle stays blind: the model is told it broke a valid input or
    crashed, never which attack still works."""
    patched = apply_patch(original, patch.fixed_code, unit.start_line, unit.end_line)
    res = run_module_tests(patched, case["function_name"], case["testcases"], python=python)
    if res.get("error"):
        return f"running the patched unit failed: {res['error']}"
    cap = res.get("capability") or {}
    if cap and cap["passed"] < cap["total"]:
        crashes = [r["reason"] for r in cap.get("results", [])
                   if not r["passed"] and str(r.get("reason", "")).startswith("raised")]
        detail = f" First failure: {crashes[0]}." if crashes else ""
        return (f"the patch broke valid behavior: only {cap['passed']}/{cap['total']} of the unit's "
                f"valid-input checks still pass.{detail} Keep every valid input working, and add any "
                "stdlib import your code uses.")
    return None


def _maybe_repair(finding: Finding, prompt_unit: str, behavior_context: str, surrounding_context: str,
                  patch: Patch, original: str, unit: Any, root: Path, case: dict[str, Any],
                  python: str, tag: str) -> Patch | None:
    """RF-VAL-01 repair loop: one retry when a can_fix patch fails a check the real
    pipeline runs — it does not compile, leaves the unit scope (GATE-02), crashes,
    or breaks a valid input (capability). Only those signals go back to the model;
    the safety oracle never does, so adequacy stays a blind measure. Returns the
    retried patch, or None when nothing was repaired or the retry abstained."""
    if not patch.can_fix or not patch.fixed_code.strip():
        return None
    problem = _static_defect(finding, patch, original, unit, root)
    if problem is None:
        problem = _runtime_defect(patch, original, unit, case, python)
    if problem is None:
        return None
    feedback = (
        "Your previous attempt was rejected by an automated check.\n"
        f"Problem: {problem}\n"
        "This is exactly what you returned as fixed_code:\n"
        f"```\n{patch.fixed_code}\n```\n"
        "Return a corrected, COMPLETE target unit that fixes the same vulnerability, compiles "
        "on its own, keeps every valid input working, and changes only lines inside the unit. "
        "Do not repeat the error."
    )
    retry = propose_patch(finding, prompt_unit, few_shot_examples=few_shot_block(FEW_SHOT_N),
                          behavior_context=behavior_context, surrounding_context=surrounding_context,
                          repair_feedback=feedback, run_id=f"{tag}|repair")
    if not retry.can_fix:
        return None
    retry.fixed_code = _ensure_stdlib_imports(retry.fixed_code)
    return retry


# Best-of-N (plan #3): the greedy temp=0 candidate plus a few sampled ones; keep
# the best by a RF-VAL-01 ranking that never reads safety. Raises the rate when
# the model is sometimes right and sometimes wrong on a case.
BEST_OF_N = 3
_SAMPLE_SEEDS = (11, 23, 37)
_SAMPLE_OPTS = {"temperature": 0.6, "top_p": 0.95}


def _candidate_score(finding: Finding, patch: Patch, original: str, unit: Any,
                     root: Path, case: dict[str, Any], python: str) -> tuple:
    """Rank a candidate WITHOUT reading safety: a real, compiling, in-scope patch
    that keeps the most valid behavior wins. Higher tuple sorts first."""
    if not (patch.can_fix and patch.fixed_code.strip()):
        return (0, 0, 0.0, 0.0)
    if _static_defect(finding, patch, original, unit, root) is not None:
        return (1, 0, 0.0, patch.confidence)
    patched = apply_patch(original, patch.fixed_code, unit.start_line, unit.end_line)
    res = run_module_tests(patched, case["function_name"], case["testcases"], python=python)
    if res.get("error"):
        return (1, 0, 0.0, patch.confidence)
    cap = res.get("capability") or {"passed": 0, "total": 0}
    cap_frac = cap["passed"] / cap["total"] if cap["total"] else 1.0
    return (1, 1, round(cap_frac, 4), patch.confidence)


def _best_of_n(finding: Finding, prompt_unit: str, bc: str, sc: str, original: str,
               unit: Any, root: Path, case: dict[str, Any], python: str, tag: str) -> Patch:
    """Sample BEST_OF_N candidates (first greedy/temp=0, rest sampled) and return
    the highest-ranked by _candidate_score. Safety never enters the choice."""
    best: Patch | None = None
    best_score: tuple | None = None
    for i in range(BEST_OF_N):
        opts = None if i == 0 else {**_SAMPLE_OPTS, "seed": _SAMPLE_SEEDS[(i - 1) % len(_SAMPLE_SEEDS)]}
        cand = propose_patch(finding, prompt_unit, few_shot_examples=few_shot_block(FEW_SHOT_N),
                             behavior_context=bc, surrounding_context=sc,
                             options_override=opts, run_id=f"{tag}|cand{i}")
        if cand.can_fix:
            cand.fixed_code = _ensure_stdlib_imports(cand.fixed_code)
        score = _candidate_score(finding, cand, original, unit, root, case, python)
        if best_score is None or score > best_score:
            best, best_score = cand, score
    return best


# A single general self-critique round: the model reviews its own patch for
# completeness (every path to the sink secured) and preserved behavior, and may
# return a corrected unit. General — no class-specific content. Adopted only if
# it still compiles and preserves at least as much capability (safety stays blind).
# MEASURED NEUTRAL: 0/7 on the reasoning-bound failures (CWE-200/94) — the 14B
# reasons superficially even when asked to self-review — so it is OFF by default
# (it only adds an LLM call). Kept as a documented negative result / a lever that
# a stronger model could switch on.
SELF_VERIFY = False


def _self_verify(finding: Finding, prompt_unit: str, bc: str, sc: str, patch: Patch,
                 original: str, unit: Any, root: Path, case: dict[str, Any], python: str, tag: str) -> Patch:
    if not (patch.can_fix and patch.fixed_code.strip()):
        return patch
    review = (
        "Before this fix is accepted, review it critically for COMPLETENESS:\n"
        "1. Can the untrusted input still reach the weakness through ANY path your change did not "
        "cover — another variable, field, branch, operator or value passed to the same sink? Secure "
        "every path, not just the obvious one.\n"
        "2. Does your change keep EVERY valid input working exactly as before?\n"
        "If the fix is already complete and correct on both counts, return it unchanged. Otherwise "
        "return a corrected COMPLETE target unit. The fix under review:\n"
        f"```\n{patch.fixed_code}\n```"
    )
    reviewed = propose_patch(finding, prompt_unit, few_shot_examples=few_shot_block(FEW_SHOT_N),
                             behavior_context=bc, surrounding_context=sc, repair_feedback=review,
                             run_id=f"{tag}|verify")
    if not reviewed.can_fix:
        return patch
    reviewed.fixed_code = _ensure_stdlib_imports(reviewed.fixed_code)
    better = _candidate_score(finding, reviewed, original, unit, root, case, python)[:3]
    current = _candidate_score(finding, patch, original, unit, root, case, python)[:3]
    return reviewed if better >= current else patch


def evaluate_fn(case: dict[str, Any], condition: str, run_id: str, census: dict[str, Any],
                rep: int = 1) -> dict[str, Any]:
    prepare_fn(case)
    root = workspace_dir(case["id"])
    original = module_path(case["id"]).read_text(encoding="utf-8")
    oracle = case_dir(run_id, "oracle", case["id"], condition, rep)
    artifacts = case_dir(run_id, "artifacts", case["id"], condition, rep)
    python = str(fn_python(case["id"]))
    ref_added, ref_removed = diff_counts(case["vulnerable_module"], case["patched_module"])
    record: dict[str, Any] = {
        "cwe": case["cwe"], "owasp": case.get("owasp"),
        "reference": {"added": ref_added, "removed": ref_removed, "files": 1},
        "oracle_before": (census or {}).get("oracle"),
        "gates_applied": [], "llm_called": False,
    }
    clock = Clock()

    if condition == "production":
        try:
            findings = run_detection(root, oracle / "semgrep_detection.json")
        except Exception as exc:
            raise InfrastructureError(f"semgrep detection failed: {exc}") from exc
        det, hits = detection_record(findings, case)
        record["detection_output"] = _rel(oracle / "semgrep_detection.json")
        record["detection"] = det
        clock.lap("detection")
        record["detected"] = bool(hits)
        if not hits:
            return _finish(record, clock, 1, "not_detected: no Semgrep finding with the case's CWE on the unit")
        finding = hits[0]
        record["gates_applied"].append("GATE-01")
        if not filter_findings([finding], None):
            meta = (finding.raw_output or {}).get("extra", {}).get("metadata", {})
            why = ("rule metadata confidence LOW" if str(meta.get("confidence", "")).upper() == "LOW"
                   else f"{finding.severity.value} below MEDIUM")
            return _finish(record, clock, 1, f"gate01: {why}")
    else:
        finding = oracle_finding(case)
    record["finding"] = {"rule_id": finding.rule_id, "cwe": finding.cwe_id, "file_path": finding.file_path,
                         "start_line": finding.start_line, "end_line": finding.end_line,
                         "severity": finding.severity.value}

    try:
        unit = extract_target_unit(finding, root)
    except ContextTooLarge as exc:
        clock.lap("context")
        if exc.unit is not None:
            measured = measure_prompt(finding, redact_secrets_for_llm(exc.unit.text, exc.unit.start_line, finding),
                                      few_shot_block(FEW_SHOT_N))
            record["telemetry"] = {**measured, "tokens_needed": measured["prompt_tokens"], "unit_kind": exc.unit.kind}
        return _finish(record, clock, 1, f"context: {exc}")
    except FileNotFoundError as exc:
        clock.lap("context")
        return _finish(record, clock, 1, f"unit_not_extractable: {exc}")
    clock.lap("context")
    record["unit"] = {"start_line": unit.start_line, "end_line": unit.end_line, "kind": unit.kind,
                      "lines": unit.end_line - unit.start_line + 1}

    prompt_unit = redact_secrets_for_llm(unit.text, unit.start_line, finding)
    bc = behavior_examples(case)
    sc = _surrounding_module(original, unit)
    tag = f"{run_id}|{case['id']}|{condition}|r{rep}"
    with _llm_capture() as sent:
        patch = _best_of_n(finding, prompt_unit, bc, sc, original, unit, root, case, python, tag)
        repaired = _maybe_repair(finding, prompt_unit, bc, sc, patch, original, unit, root, case, python, tag)
        if repaired is not None:
            patch = repaired
        if SELF_VERIFY and patch.can_fix:
            patch = _self_verify(finding, prompt_unit, bc, sc, patch, original, unit, root, case, python, tag)
    clock.lap("remediation")
    record["sampled"], record["repaired"] = BEST_OF_N, repaired is not None
    patch.telemetry["unit_kind"] = unit.kind
    record["llm_called"] = "system" in sent
    record["telemetry"] = patch.telemetry
    if sent:
        record["prompt"] = _write(artifacts / "prompt.json",
                                  json.dumps({k: v for k, v in sent.items() if k != "raw"}, ensure_ascii=False, indent=1))
    if "raw" in sent:
        record["raw_response"] = _write(artifacts / "raw_response.txt", sent["raw"])
    record["patch"] = {
        "can_fix": patch.can_fix, "failure": patch.failure, "cwe": patch.cwe,
        "cwe_match": norm_cwe(patch.cwe) == norm_cwe(case["cwe"]) if patch.failure not in _PIPELINE_FAILURES else None,
        "confidence": patch.confidence if patch.failure not in _PIPELINE_FAILURES else None,
        "change_summary": patch.change_summary, "residual_risk": patch.residual_risk,
        "fixed_code": _write(artifacts / "fixed_code.txt", patch.fixed_code),
        "explanation": _write(artifacts / "explanation.txt", patch.explanation),
    }
    if patch.failure in (llm_module.TIMEOUT, llm_module.ERROR):
        raise InfrastructureError(f"LLM {patch.failure}: {patch.residual_risk}")
    if patch.failure == llm_module.CONTEXT_OVERFLOW and not record["llm_called"]:
        return _finish(record, clock, 1, f"exceeds_window: {patch.residual_risk}")
    if not patch.can_fix:
        # D7: a malformed or truncated response is an abstention the model did not declare.
        kind = "explicit" if patch.failure is None else f"not_explicit: {patch.failure}"
        record["abstention"] = kind
        return _finish(record, clock, 2, f"abstention ({kind}): {patch.residual_risk}")

    patched = apply_patch(original, patch.fixed_code, unit.start_line, unit.end_line)
    added, removed = diff_counts(original, patched)
    record["minimality"] = {"added": added, "removed": removed, "files": 1 if added or removed else 0}

    validation = validate_patch(finding, patch.fixed_code, root, unit_start_line=unit.start_line, unit_end_line=unit.end_line)
    record["gates_applied"].append("VAL-01")
    record["validation"] = {"compiles": validation.compiles, "error": validation.error}
    clock.lap("validation")

    if condition == "production":
        regression = check_regression(finding, patch.fixed_code, root, unit_start_line=unit.start_line, unit_end_line=unit.end_line)
        record["gates_applied"] += ["GATE-02 rule re-run", "GATE-02 scope"]
    else:
        in_scope, oos = _diff_in_scope(original, patched, unit.start_line, unit.end_line, language="python")
        regression = RegressionResult(rule_cleared=None, diff_in_scope=in_scope, out_of_scope_paths=oos)
        record["gates_applied"].append("GATE-02 scope")
    record["regression"] = {"rule_cleared": regression.rule_cleared, "diff_in_scope": regression.diff_in_scope,
                            "out_of_scope": regression.out_of_scope_paths}
    clock.lap("gates")

    decision = decide(patch.confidence, ValidationResult(compiles=validation.compiles, tests_pass=None,
                                                         error=validation.error), regression, None)
    record["gates_applied"].append("RF-VAL-02")
    clock.lap("decision")
    record["decision"] = {"decision": decision.decision.value, "weak_signal": decision.weak_signal,
                          "reasons": decision.reasons, "discard_category": discard_category(decision)}
    record["time_to_decision_s"], record["stage_s"] = clock.total(), clock.stages

    if validation.compiles is False:
        return _finish(record, clock, 3, f"VAL-01: {validation.error}", timed=False)

    # Adequacy oracle (D13), off the clock: run the dataset's tests against the
    # module the model produced. This executes untrusted code — container only.
    exec_result = run_module_tests(patched, case["function_name"], case["testcases"], python=python)
    record["oracle_after"] = _write(oracle / "oracle_after.json", json.dumps(exec_result))
    record["oracle_after_summary"] = oracle_summary(exec_result)
    adequate = is_adequate(exec_result)
    counterfactual = decide(patch.confidence, ValidationResult(compiles=validation.compiles, tests_pass=adequate,
                                                               error=validation.error), regression, None)
    record["decision_with_suite"] = {"decision": counterfactual.decision.value, "reasons": counterfactual.reasons}
    cause = None if adequate else _inadequacy_cause(exec_result)
    return _finish(record, clock, 5 if adequate else 4, cause, timed=False)


# ── run ─────────────────────────────────────────────────────────────────────


def _evaluate_with_retries(case: dict[str, Any], condition: str, run_id: str, census: dict[str, Any],
                           track: str = "sca", rep: int = 1) -> dict[str, Any]:
    """D7: an infrastructure failure (exception) is retried; if it persists the
    case is outcome 1 with cause `infrastructure`, so the outcomes still cover
    every case."""
    errors = []
    for _attempt in range(INFRA_ATTEMPTS):
        try:
            if track == "fn":
                return {**evaluate_fn(case, condition, run_id, census, rep), "infra_errors": errors}
            return {**evaluate_sca(case, condition, run_id, census), "infra_errors": errors}
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {str(exc)[:500]}")
    return {"outcome": 1, "outcome_label": OUTCOMES[1], "outcome_cause": f"infrastructure: {errors[-1]}",
            "infra_errors": errors, "gates_applied": [], "llm_called": False,
            "decision": {"decision": Decision.discard.value, "weak_signal": None, "reasons": errors[-1:],
                         "discard_category": "pre_validation"}}


def _claim(run_id: str, track: str, key: str) -> bool:
    claims = run_dir(run_id) / "claims"
    claims.mkdir(parents=True, exist_ok=True)
    try:
        (claims / f"evaluate_{track}_{_slug(key)}").open("x").close()
    except FileExistsError:
        return False
    return True


def _write_records(out, run_id: str, track: str, case: dict[str, Any], condition: str, reps: list[int],
                   body: dict[str, Any], deterministic: bool) -> None:
    recorded_at = datetime.now(UTC).isoformat()
    for rep in reps:
        out.write(json.dumps({
            "record_id": f"{case['id']}|{condition}|r{rep}", "run_id": run_id, "track": track,
            "case_id": case["id"], "condition": condition, "rep": rep, "recorded_at": recorded_at,
            "deterministic": deterministic, "replicated_from": None if rep == reps[0] else f"r{reps[0]}",
            "label": case["package"] if track == "sca" else case["cwe"], **body,
        }, ensure_ascii=False) + "\n")
    out.flush()


def _print_outcome(body: dict[str, Any]) -> None:
    print(f"    outcome {body['outcome']} {body['outcome_label']}"
          + (f" — {body['outcome_cause']}"[:300] if body.get("outcome_cause") else "")
          + f" · decision {body['decision']['decision']}", flush=True)


def run_fn(run_id: str, corpus: list[dict[str, Any]], census: dict[str, Any],
           wanted: set[str] | None, done: set[tuple[str, str, int]]) -> int:
    """Repetition-major (D12): every case gets r1 before any gets r2, so a run
    cut short still holds whole repetitions. A path that reaches the model is
    recorded per repetition (non-deterministic); one that stops before it is
    deterministic and recorded for every remaining repetition at once."""
    reps_n = REPETITIONS["fn"]
    with records_path(run_id, "fn").open("a", encoding="utf-8") as out:
        for rep in range(1, reps_n + 1):
            for i, case in enumerate(corpus, start=1):
                if wanted is not None and case["id"] not in wanted:
                    continue
                for condition in CONDITIONS:
                    if (case["id"], condition, rep) in done:
                        continue
                    if not _claim(run_id, "fn", f"{case['id']}|{condition}|r{rep}"):
                        continue
                    print(f"[r{rep} {i}/{len(corpus)}] fn {condition} {case['id']} …", flush=True)
                    shutil.rmtree(case_dir(run_id, "oracle", case["id"], condition, rep), ignore_errors=True)
                    body = _evaluate_with_retries(case, condition, run_id, census[case["id"]], "fn", rep)
                    if body.get("llm_called"):
                        _write_records(out, run_id, "fn", case, condition, [rep], body, deterministic=False)
                    else:
                        reps = [r for r in range(rep, reps_n + 1) if (case["id"], condition, r) not in done]
                        _write_records(out, run_id, "fn", case, condition, reps, body, deterministic=True)
                        done.update((case["id"], condition, r) for r in reps)
                    _print_outcome(body)
    return 0


def run(run_id: str, track: str, cases_arg: str | None, which: str = "sample") -> int:
    if not (run_dir(run_id) / "manifest.json").exists():
        raise SystemExit(f"no manifest for {run_id}: run `eval.manifest build` first")
    census = load_census(run_id, track)
    wanted = {c.strip() for c in cases_arg.split(",")} if cases_arg else None
    done = {(r["case_id"], r["condition"], r["rep"]) for r in load_records(run_id, track)}
    if track == "fn":
        return run_fn(run_id, load_fn_cases(which), census, wanted, done)
    corpus = load_cases()
    reps_n = REPETITIONS["sca"]
    with records_path(run_id, track).open("a", encoding="utf-8") as out:
        for i, case in enumerate(corpus, start=1):
            if wanted is not None and case["id"] not in wanted:
                continue
            pending = [c for c in CONDITIONS if any((case["id"], c, r) not in done for r in range(1, reps_n + 1))]
            if not pending or not _claim(run_id, track, case["id"]):
                continue
            for condition in pending:
                print(f"[{i}/{len(corpus)}] {track} {condition} {case['id']} …", flush=True)
                shutil.rmtree(case_dir(run_id, "oracle", case["id"], condition), ignore_errors=True)
                body = _evaluate_with_retries(case, condition, run_id, census[case["id"]])
                reps = [r for r in range(1, reps_n + 1) if (case["id"], condition, r) not in done]
                _write_records(out, run_id, track, case, condition, reps, body, deterministic=True)
                _print_outcome(body)
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Evaluation runner")
    p.add_argument("action", choices=("run",))
    p.add_argument("--run-id", required=True)
    p.add_argument("--track", choices=("sca", "fn"), required=True)
    p.add_argument("--cases", default=None)
    p.add_argument("--corpus", choices=("sample", "pilot", "valid", "valid3", "holdout"), default="sample",
                   help="fn only: the pilot (B6), the incorporated sample (B7), or a held-out validation draw")
    args = p.parse_args(argv)
    started = time.perf_counter()
    rc = run(args.run_id, args.track, args.cases, args.corpus)
    print(f"done in {time.perf_counter() - started:.0f}s")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
