"""Chapter VI remediation evaluation: start from CONFIRMED vulnerabilities and
measure only what Mendra does with them.

  SAST  oracle finding (known vulnerable unit + the case's CWE) → RF-SAST-02
        → RF-LLM-01 → RF-VAL-01 → RF-GATE-02 (scope only) → RF-VAL-02
  SCA   real Trivy finding → SCA bumper (no LLM) → RF-VAL-01 → RF-GATE-02 → RF-VAL-02

Detection is not a variable here (it measures Semgrep/Trivy, not Mendra);
eval.detection keeps the production detection numbers for context.

Usage:
  python -m eval.run_eval [--track sast|sca|all] [--cases ID,ID]

Resumable: one JSON line per case in out/<track>_results.jsonl, flushed after
each case; cases already present are skipped. New corpus cases can be appended
later as long as the frozen config (out/run_metadata.json) is unchanged — the
runner refuses to append under a different config fingerprint.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from app.core.config import settings
from app.engines import trivy as trivy_engine
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation import llm as llm_module
from app.remediation.context import ContextTooLarge, apply_patch, extract_target_unit
from app.remediation.decision import (
    DEFAULT_AUTO_CONFIDENCE,
    DEFAULT_MIN_CONFIDENCE,
    Decision,
    DecisionResult,
    decide,
)
from app.remediation.few_shot import few_shot_block
from app.remediation.llm import Patch, propose_patch
from app.remediation.redact import redact_secrets_for_llm
from app.remediation.regression import RegressionResult, _diff_in_scope, check_regression
from app.remediation.sca_bumper import propose_sca_bump
from app.remediation.validator import ValidationResult, validate_patch

from .metrics import diff_counts, is_test_path, major_version
from .prepare import (
    CORPUS_DIR,
    EVAL_DIR,
    TRACKS,
    add_selection_args,
    advisory_ids,
    load_cases,
    select_cases,
    set_pinned_version,
    venv_env,
    workspace_dir,
)

OUT_DIR = EVAL_DIR / "out"
METADATA_PATH = OUT_DIR / "run_metadata.json"
TEST_TIMEOUT_SECONDS = 1800
# pytest exit 5 = no tests collected: when the only test file is the exploit
# itself, the baseline is empty and there is nothing for a patch to break.
BASELINE_OK = (0, 5)
# Same default the worker applies when a repo has no Configuration row.
FEW_SHOT_N = 1
ORACLE_RULE_ID = "eval.oracle-detection"
CWE_NAMES: dict[str, str] = json.loads((CORPUS_DIR / "cwe_names.json").read_text(encoding="utf-8"))["names"]
_PIPELINE_FAILURES = {llm_module.TIMEOUT, llm_module.ERROR, llm_module.CONTEXT_OVERFLOW, llm_module.MALFORMED}


def results_path(track: str) -> Path:
    return OUT_DIR / f"{track}_results.jsonl"


@dataclass
class CaseRecord:
    id: str
    track: str
    label: str                      # SAST: case CWE; SCA: package
    fix_scope: str | None = None    # SAST only
    # proposed | abstention | context_overflow | timeout | malformed | error
    outcome: str | None = None
    outcome_reason: str | None = None
    confidence: float | None = None
    model_cwe: str | None = None
    cwe_match: bool | None = None
    explanation_nonempty: bool | None = None
    prompt_tokens: int | None = None
    syntactic_valid: bool | None = None
    exploit_fails_before: bool | None = None
    exploit_passes_after: bool | None = None
    baseline_green_before: bool | None = None
    baseline_green_after: bool | None = None
    advisory_cleared: bool | None = None  # SCA: Trivy no longer reports the id
    functional_adequate: bool | None = None
    excluded_tests: dict[str, list[str]] = field(default_factory=dict)
    rule_cleared: bool | None = None      # SAST: always None (no originating rule)
    scope_ok: bool | None = None
    decision: str | None = None
    weak_signal: str | None = None
    discard_reason: str | None = None     # scope | rule | compile | confidence
    decision_reasons: list[str] = field(default_factory=list)
    mendra_added: int | None = None
    mendra_removed: int | None = None
    mendra_files: int | None = None
    ref_added: int | None = None
    ref_removed: int | None = None
    ref_files: int | None = None
    major_bump: bool | None = None        # SCA only
    time_to_decision_s: float | None = None
    stage_s: dict[str, float] = field(default_factory=dict)
    error: str | None = None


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


# ── SAST track ──────────────────────────────────────────────────────────────


def run_sast(case: dict[str, Any], noise: dict[str, list[str]]) -> CaseRecord:
    rec = CaseRecord(id=case["id"], track="sast", label=case["cwe"], fix_scope=case.get("fix_scope"),
                     excluded_tests=noise)
    root = workspace_dir(case["id"])
    vuln_dir, fixed_dir = root / "vulnerable", root / "fixed"
    if not (vuln_dir.is_dir() and fixed_dir.is_dir()):
        rec.outcome, rec.error = llm_module.ERROR, "workspace not prepared (run eval.prepare)"
        return rec
    rel = case["target_unit"]["file_path"]
    rec.ref_added, rec.ref_removed, rec.ref_files = _maintainer_diff(vuln_dir, case)

    # Ground truth, off the clock.
    rec.exploit_fails_before = not _run_cmd(case["exploit_test_cmd"], vuln_dir)
    rec.baseline_green_before = _run_cmd(case["baseline_test_cmd"], vuln_dir, ok=BASELINE_OK)

    finding = _oracle_finding(case)
    clock = Clock()
    try:
        target = extract_target_unit(finding, vuln_dir)
    except ContextTooLarge as exc:
        clock.lap("context")
        return _finish_failure(rec, clock, llm_module.CONTEXT_OVERFLOW, f"context: {exc}")
    clock.lap("context")

    prompt_unit = redact_secrets_for_llm(target.text, target.start_line, finding)
    patch = propose_patch(finding, prompt_unit, few_shot_examples=few_shot_block(FEW_SHOT_N))
    clock.lap("llm")
    _record_model_fields(rec, patch, case["cwe"])
    if not patch.can_fix:
        return _finish_failure(rec, clock, patch.failure or "abstention", patch.residual_risk)
    rec.outcome = "proposed"

    original = (vuln_dir / rel).read_text(encoding="utf-8", errors="replace")
    patched = apply_patch(original, patch.fixed_code, target.start_line, target.end_line)
    rec.mendra_added, rec.mendra_removed = diff_counts(original, patched)
    rec.mendra_files = 1 if (rec.mendra_added or rec.mendra_removed) else 0

    validation = validate_patch(finding, patch.fixed_code, vuln_dir,
                                unit_start_line=target.start_line, unit_end_line=target.end_line)
    rec.syntactic_valid = validation.compiles
    if validation.compiles is not False:
        # RF-VAL-01 signal for decide(): the baseline suite, which exists before
        # the fix. The exploit test arrives with the fix commit, so feeding it
        # to the matrix would leak the adequacy oracle into the decision.
        with _patched_in_place(vuln_dir / rel, patch.fixed_code, target.start_line, target.end_line):
            rec.baseline_green_after = _run_cmd(case["baseline_test_cmd"], vuln_dir, ok=BASELINE_OK)
        validation = ValidationResult(compiles=validation.compiles, tests_pass=rec.baseline_green_after,
                                      error=validation.error)
    clock.lap("validation")

    # GATE-02 with no originating rule: scope check only, rule_cleared = None.
    in_scope, out_of_scope = _diff_in_scope(original, patched, target.start_line, target.end_line,
                                            language="python")
    regression = RegressionResult(rule_cleared=None, diff_in_scope=in_scope, out_of_scope_paths=out_of_scope)
    rec.scope_ok = regression.diff_in_scope
    clock.lap("gates")

    _decide(rec, patch.confidence, validation, regression, clock)

    # Adequacy oracle, off the clock.
    if validation.compiles is not False:
        with _patched_in_place(vuln_dir / rel, patch.fixed_code, target.start_line, target.end_line):
            rec.exploit_passes_after = _run_cmd(case["exploit_test_cmd"], vuln_dir)
    rec.functional_adequate = sast_adequacy(rec)
    return rec


def _oracle_finding(case: dict[str, Any]) -> Finding:
    """What a scanner would hand over, and nothing more: location (the target
    unit), CWE and its MITRE name, and a neutral message. The advisory text is
    deliberately left out — a scanner rule would not have it either."""
    unit, cwe = case["target_unit"], case["cwe"]
    name = CWE_NAMES.get(cwe)
    return Finding(
        scan_run_id="eval", repository_id="eval", engine=FindingEngine.semgrep,
        rule_id=ORACLE_RULE_ID, cwe_id=cwe, cwe_name=name, severity=FindingSeverity.high,
        message=f"{cwe} ({name}) reported in this code unit.",
        file_path=unit["file_path"], start_line=unit["start_line"], end_line=unit["end_line"],
        language="python", raw_output={}, fingerprint=f"oracle:{case['id']}",
    )


def _maintainer_diff(repo_dir: Path, case: dict[str, Any]) -> tuple[int, int, int]:
    """Lines added/removed and files touched by the human fix, counting
    non-test Python sources only (the fix commit usually also adds the exploit test)."""
    out = subprocess.run(
        ["git", "diff", "--numstat", case["vulnerable_commit"], case["fixed_commit"]],
        cwd=repo_dir, capture_output=True, text=True, check=True,
    ).stdout
    test_files = set(case.get("test_files", []))
    added = removed = files = 0
    for line in out.splitlines():
        a, r, path = line.split("\t", 2)
        if a == "-" or not path.endswith(".py") or path in test_files or is_test_path(path):
            continue
        added, removed, files = added + int(a), removed + int(r), files + 1
    return added, removed, files


def sast_adequacy(rec: CaseRecord) -> bool | None:
    """Exploit red before and green after, baseline green after. None when the
    ground truth did not hold before the patch (nothing to attest)."""
    if rec.exploit_fails_before is not True or rec.baseline_green_before is not True:
        return None
    if rec.outcome != "proposed" or rec.syntactic_valid is False:
        return False
    return bool(rec.exploit_passes_after and rec.baseline_green_after)


# ── SCA track ───────────────────────────────────────────────────────────────


def run_sca(case: dict[str, Any], noise: dict[str, list[str]]) -> CaseRecord:
    rec = CaseRecord(id=case["id"], track="sca", label=case["package"], excluded_tests=noise)
    project_dir = workspace_dir(case["id"]) / "project"
    if not project_dir.is_dir():
        rec.outcome, rec.error = llm_module.ERROR, "workspace not prepared (run eval.prepare)"
        return rec
    manifest = project_dir / case["manifest_path"]
    original = manifest.read_text(encoding="utf-8")
    try:
        set_pinned_version(manifest, case["package"], case["fixed_version"], current=case["vulnerable_version"])
        rec.ref_added, rec.ref_removed = diff_counts(original, manifest.read_text(encoding="utf-8"))
        rec.ref_files = 1
    finally:
        manifest.write_text(original, encoding="utf-8")

    rec.baseline_green_before = _run_cmd(case["baseline_test_cmd"], project_dir, ok=BASELINE_OK)
    hits = _trivy_hits(project_dir, case)
    if not hits:
        rec.outcome, rec.error = llm_module.ERROR, "Trivy did not report the advisory on the vulnerable version"
        return rec
    finding = hits[0]

    clock = Clock()
    patch = propose_sca_bump(finding, project_dir)
    clock.lap("bump")
    rec.confidence = patch.confidence
    if not patch.can_fix:
        return _finish_failure(rec, clock, patch.failure or "abstention", patch.residual_risk)
    rec.outcome = "proposed"
    start, end = finding.start_line, finding.end_line

    patched = apply_patch(original, patch.fixed_code, start, end)
    rec.mendra_added, rec.mendra_removed = diff_counts(original, patched)
    rec.mendra_files = 1 if (rec.mendra_added or rec.mendra_removed) else 0
    proposed = (finding.raw_output or {}).get("FixedVersion", "")
    rec.major_bump = _crosses_major(case["vulnerable_version"], patch.fixed_code, proposed)

    validation = validate_patch(finding, patch.fixed_code, project_dir, unit_start_line=start, unit_end_line=end)
    rec.syntactic_valid = validation.compiles
    if validation.compiles is not False:
        with _patched_in_place(manifest, patch.fixed_code, start, end):
            rec.baseline_green_after = _run_cmd(case["baseline_test_cmd"], project_dir, ok=BASELINE_OK)
        validation = ValidationResult(compiles=validation.compiles, tests_pass=rec.baseline_green_after,
                                      error=validation.error)
    clock.lap("validation")

    # GATE-02 for SCA = Trivy re-run on the bumped manifest + scope check.
    regression = check_regression(finding, patch.fixed_code, project_dir, unit_start_line=start, unit_end_line=end)
    rec.rule_cleared, rec.scope_ok = regression.rule_cleared, regression.diff_in_scope
    rec.advisory_cleared = regression.rule_cleared
    clock.lap("gates")

    _decide(rec, patch.confidence, validation, regression, clock)
    rec.functional_adequate = sca_adequacy(rec)
    return rec


def _trivy_hits(tree: Path, case: dict[str, Any]) -> list[Finding]:
    ids = advisory_ids(case["id"])
    hits = []
    for vuln in trivy_engine.iter_vulnerabilities(trivy_engine.run_trivy(tree)):
        if vuln.get("PkgName", "").lower() != case["package"].lower():
            continue
        if vuln.get("_target", "").replace("\\", "/") != case["manifest_path"]:
            continue
        reported = {vuln.get("VulnerabilityID", ""), *(vuln.get("VendorIDs") or [])}
        if not {r.upper() for r in reported} & ids:
            continue
        hits.append(trivy_engine.parse_finding(vuln, "eval", "eval", "eval", repo_root=tree))
    return hits


def _crosses_major(current: str, fixed_code: str, fallback: str) -> bool | None:
    new = fixed_code.split("==", 1)[1] if "==" in fixed_code else fallback
    old_major, new_major = major_version(current), major_version(new)
    if old_major is None or new_major is None:
        return None
    return new_major > old_major


def sca_adequacy(rec: CaseRecord) -> bool | None:
    if rec.baseline_green_before is not True:
        return None
    if rec.outcome != "proposed" or rec.syntactic_valid is False:
        return False
    return bool(rec.advisory_cleared and rec.baseline_green_after)


# ── shared steps ────────────────────────────────────────────────────────────


def _record_model_fields(rec: CaseRecord, patch: Patch, case_cwe: str) -> None:
    rec.prompt_tokens = patch.prompt_tokens
    if patch.failure in _PIPELINE_FAILURES:
        return
    rec.confidence = patch.confidence
    rec.model_cwe = patch.cwe
    rec.cwe_match = _norm_cwe(patch.cwe) == _norm_cwe(case_cwe)
    rec.explanation_nonempty = bool(patch.explanation.strip())


def _norm_cwe(cwe: str | None) -> str:
    m = re.search(r"\d+", cwe or "")
    return f"CWE-{int(m.group())}" if m else ""


def _finish_failure(rec: CaseRecord, clock: Clock, outcome: str, reason: str) -> CaseRecord:
    rec.outcome, rec.outcome_reason = outcome, reason
    rec.stage_s, rec.time_to_decision_s = clock.stages, clock.total()
    rec.decision = Decision.discard.value
    rec.functional_adequate = sast_adequacy(rec) if rec.track == "sast" else sca_adequacy(rec)
    return rec


def _decide(rec: CaseRecord, confidence: float, validation: ValidationResult,
            regression: RegressionResult, clock: Clock) -> None:
    result = decide(confidence, validation, regression, None)
    clock.lap("decision")
    rec.decision, rec.weak_signal, rec.decision_reasons = result.decision.value, result.weak_signal, result.reasons
    rec.discard_reason = discard_category(result)
    rec.stage_s, rec.time_to_decision_s = clock.stages, clock.total()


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


@contextmanager
def _patched_in_place(target: Path, fixed_code: str, start: int, end: int) -> Iterator[None]:
    """Patch the checkout itself rather than a copy: projects are installed
    editable into their venv, so a copy would still import the unpatched code."""
    original = target.read_bytes()
    text = original.decode("utf-8", errors="replace")
    target.write_text(apply_patch(text, fixed_code, start, end), encoding="utf-8")
    try:
        yield
    finally:
        target.write_bytes(original)


def run_cmd_rc(cmd: str, cwd: Path, log: Path | None = None) -> int:
    """Exit status of a corpus test command run in the checkout's venv; -1 on timeout."""
    try:
        result = subprocess.run(
            shlex.split(cmd), cwd=cwd, env=venv_env(cwd), capture_output=True, text=True,
            timeout=TEST_TIMEOUT_SECONDS,
        )
        rc, output = result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        rc, output = -1, f"timed out after {TEST_TIMEOUT_SECONDS}s"
    if log:
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(f"$ {cmd}\n[exit {rc}]\n{output}", encoding="utf-8")
    _drop_special_files(cwd)
    return rc


def _drop_special_files(root: Path) -> None:
    """Remove sockets and FIFOs a test run left in the checkout (privacyidea's
    gpg-agent); the copytree-based gates would otherwise fail on them."""
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISSOCK(mode) or stat.S_ISFIFO(mode):
                path.unlink(missing_ok=True)


def _run_cmd(cmd: str, cwd: Path, ok: tuple[int, ...] = (0,)) -> bool:
    return run_cmd_rc(cmd, cwd) in ok


def _noise(track: str) -> dict[str, dict[str, list[str]]]:
    """Tests deselected per case because they also fail on the reference checkout."""
    path = OUT_DIR / f"reproduce_{track}.jsonl"
    if not path.exists():
        return {}
    verdicts = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {v["id"]: v.get("deselected_as_noise") or {} for v in verdicts}


# ── frozen config + metadata ────────────────────────────────────────────────


def _sha256_tree(*paths: Path) -> str:
    h = hashlib.sha256()
    for root in paths:
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        for p in files:
            h.update(PurePosixPath(p.relative_to(root.parent)).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _model_digest() -> str | None:
    tags = httpx.get(f"{settings.ollama_url.rstrip('/')}/api/tags", timeout=10).json()
    for m in tags.get("models", []):
        if m.get("name") in (settings.llm_model, f"{settings.llm_model}:latest"):
            return m.get("digest")
    return None


def frozen_config() -> dict[str, Any]:
    """Everything that must not change between the first cut and any appended case."""
    remediation = Path(llm_module.__file__).parent
    return {
        "llm_model": settings.llm_model,
        "llm_model_digest": _model_digest(),
        "llm_num_ctx": settings.llm_num_ctx,
        "llm_seed": settings.llm_seed,
        "few_shot_n": FEW_SHOT_N,
        "publish_confidence": DEFAULT_AUTO_CONFIDENCE,
        "min_confidence": DEFAULT_MIN_CONFIDENCE,
        "prompts_sha256": _sha256_tree(remediation / "prompts"),
        "rag_sha256": _sha256_tree(remediation / "cwe_context.json"),
        "decision_sha256": _sha256_tree(remediation / "decision.py"),
        "few_shot_sha256": _sha256_tree(remediation / "few_shot.py"),
    }


def _tool_version(cmd: list[str]) -> str | None:
    if shutil.which(cmd[0]) is None:
        return None
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip() or None


def _trivy_db_date() -> str | None:
    out = _tool_version(["trivy", "version", "--format", "json"])
    try:
        return json.loads(out)["VulnerabilityDB"]["UpdatedAt"] if out else None
    except (ValueError, KeyError):
        return None


def _load_or_create_metadata(config: dict[str, Any]) -> dict[str, Any]:
    if METADATA_PATH.exists():
        meta = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
        if meta["frozen_config"] != config:
            changed = sorted(k for k in config if meta["frozen_config"].get(k) != config[k])
            raise SystemExit(f"frozen config changed since {meta['tag']}: {changed} — refusing to append")
        return meta
    return {
        "tag": os.environ.get("MENDRA_TAG"),
        "mendra_commit": os.environ.get("MENDRA_COMMIT"),
        "created_at": datetime.now(UTC).isoformat(),
        "hardware": os.environ.get("EVAL_HARDWARE"),
        "semgrep_version": _tool_version(["semgrep", "--version"]),
        "trivy_version": next(iter((_tool_version(["trivy", "--version"]) or "").splitlines()), None),
        "trivy_db_updated_at": _trivy_db_date(),
        "frozen_config": config,
        "vcs": "dry-run (no MR opened)",
        "first_cut": {t: [c["id"] for c in load_cases(t)] for t in TRACKS},
        "runs": [],
    }


def _write_metadata(meta: dict[str, Any]) -> None:
    done = {t: _done_ids(t) for t in TRACKS}
    meta["case_counts"] = {t: len(ids) for t, ids in done.items()}
    meta["appended_after_first_cut"] = {t: sorted(done[t] - set(meta["first_cut"][t])) for t in TRACKS}
    METADATA_PATH.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")


def load_results(track: str) -> list[dict[str, Any]]:
    """Last record per id: an infrastructure error is retried on resume and the
    retry's line supersedes it."""
    path = results_path(track)
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return list({r["id"]: r for r in rows}.values())


def _done_ids(track: str) -> set[str]:
    return {r["id"] for r in load_results(track) if not r.get("error")}


def _preflight(tracks: set[str]) -> list[str]:
    tools = ["git"] + (["trivy"] if "sca" in tracks else [])
    problems = [f"{t} not found on PATH" for t in tools if shutil.which(t) is None]
    try:
        if _model_digest() is None:
            problems.append(f"model {settings.llm_model} not pulled in Ollama")
    except Exception as exc:
        problems.append(f"Ollama unreachable at {settings.ollama_url}: {exc}")
    return problems


def _print_oneline(rec: CaseRecord) -> None:
    mark = {True: "✓", False: "✗"}
    print(
        f"    outcome={rec.outcome} syntax={mark.get(rec.syntactic_valid, '·')} "
        f"scope={mark.get(rec.scope_ok, '·')} adequate={mark.get(rec.functional_adequate, '·')} "
        f"decision={rec.decision} conf={rec.confidence} t={rec.time_to_decision_s}s"
        + (f" ERROR: {rec.error}" if rec.error else ""),
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    p = argparse.ArgumentParser(description="Chapter VI remediation evaluation")
    add_selection_args(p)
    args = p.parse_args(argv)
    selected = select_cases(args.track, args.cases)
    problems = _preflight({t for t, _ in selected})
    if problems:
        for msg in problems:
            print(f"preflight: {msg}", file=sys.stderr)
        return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    meta = _load_or_create_metadata(frozen_config())
    meta["runs"].append({"started_at": datetime.now(UTC).isoformat(), "track": args.track})
    _write_metadata(meta)

    done = {t: _done_ids(t) for t in TRACKS}
    noise = {t: _noise(t) for t in TRACKS}
    pending = [(t, c) for t, c in selected if c["id"] not in done[t]]
    print(f"{len(selected) - len(pending)} cases already done, {len(pending)} to run", flush=True)
    for i, (track, case) in enumerate(pending, start=1):
        print(f"[{i}/{len(pending)}] {track} {case['id']} …", flush=True)
        case_noise = noise[track].get(case["id"], {})
        try:
            rec = run_sast(case, case_noise) if track == "sast" else run_sca(case, case_noise)
        except Exception as exc:
            rec = CaseRecord(id=case["id"], track=track,
                             label=case.get("cwe") if track == "sast" else case.get("package"),
                             fix_scope=case.get("fix_scope"), outcome=llm_module.ERROR, error=f"crashed: {exc}")
        with results_path(track).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(rec), ensure_ascii=False) + "\n")
        _print_oneline(rec)
        _write_metadata(meta)

    meta["runs"][-1]["finished_at"] = datetime.now(UTC).isoformat()
    _write_metadata(meta)
    print("done (next: python -m eval.report)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
