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
import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.engines import trivy as trivy_engine
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.context import apply_patch
from app.remediation.decision import Decision, DecisionResult, decide
from app.remediation.gate import filter_findings
from app.remediation.regression import RegressionResult, _diff_in_scope, check_regression
from app.remediation.sca_bumper import _find_dep_line, propose_sca_bump
from app.remediation.validator import ValidationResult, validate_patch

from .census import load_census, oracle_dir
from .manifest import run_dir
from .metrics import diff_counts, is_test_path
from .oracle import BASELINE_OK, patched_in_place, run_cmd_rc
from .prepare import _slug, advisory_ids, load_cases, prepare_sca, set_pinned_version, workspace_dir

CONDITIONS = ("production", "known_finding")
REPETITIONS = 3
OUTCOMES = {1: "pre_model_discard", 2: "abstention", 3: "syntax_invalid", 4: "not_adequate", 5: "adequate"}
INFRA_ATTEMPTS = 3
# Same default the worker applies when a repo has no Configuration row.
FEW_SHOT_N = 1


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


# ── run ─────────────────────────────────────────────────────────────────────


def _evaluate_with_retries(case: dict[str, Any], condition: str, run_id: str, census: dict[str, Any]) -> dict[str, Any]:
    """D7: an infrastructure failure (exception) is retried; if it persists the
    case is outcome 1 with cause `infrastructure`, so the outcomes still cover
    every case."""
    errors = []
    for _attempt in range(INFRA_ATTEMPTS):
        try:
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
            "label": case["package"], **body,
        }, ensure_ascii=False) + "\n")
    out.flush()


def _print_outcome(body: dict[str, Any]) -> None:
    print(f"    outcome {body['outcome']} {body['outcome_label']}"
          + (f" — {body['outcome_cause']}"[:300] if body.get("outcome_cause") else "")
          + f" · decision {body['decision']['decision']}", flush=True)


def run(run_id: str, track: str, cases_arg: str | None) -> int:
    if not (run_dir(run_id) / "manifest.json").exists():
        raise SystemExit(f"no manifest for {run_id}: run `eval.manifest build` first")
    census = load_census(run_id, track)
    corpus = load_cases()
    wanted = {c.strip() for c in cases_arg.split(",")} if cases_arg else None
    done = {(r["case_id"], r["condition"], r["rep"]) for r in load_records(run_id, track)}
    with records_path(run_id, track).open("a", encoding="utf-8") as out:
        for i, case in enumerate(corpus, start=1):
            if wanted is not None and case["id"] not in wanted:
                continue
            pending = [c for c in CONDITIONS if any((case["id"], c, r) not in done for r in range(1, REPETITIONS + 1))]
            if not pending or not _claim(run_id, track, case["id"]):
                continue
            for condition in pending:
                print(f"[{i}/{len(corpus)}] {track} {condition} {case['id']} …", flush=True)
                shutil.rmtree(case_dir(run_id, "oracle", case["id"], condition), ignore_errors=True)
                body = _evaluate_with_retries(case, condition, run_id, census[case["id"]])
                reps = [r for r in range(1, REPETITIONS + 1) if (case["id"], condition, r) not in done]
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
    p.add_argument("--track", choices=("sca",), required=True)
    p.add_argument("--cases", default=None)
    args = p.parse_args(argv)
    started = time.perf_counter()
    rc = run(args.run_id, args.track, args.cases)
    print(f"done in {time.perf_counter() - started:.0f}s")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
