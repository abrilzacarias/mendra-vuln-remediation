import shutil
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import git
import structlog

from app.core.config import settings
from sqlalchemy.orm import Session

from app.core.database import get_session
from app.core.telemetry import discard_reason, log_event
from app.engines import gitleaks as gitleaks_engine
from app.engines import semgrep as semgrep_engine
from app.engines import trivy as trivy_engine
from app.models.dependency import Dependency
from app.models.event_log import EventLog
from app.models.finding import Finding, FindingEngine, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus
from app.remediation.context import ContextTooLarge, TargetUnit, apply_patch, extract_target_unit
from app.remediation.decision import WEAK_TESTS, Decision, decide
from app.remediation.gate import partition_findings
from app.remediation.llm import measure_prompt, propose_patch
from app.remediation.project_context import ProjectContext, build_project_context
from app.remediation.regression import check_regression
from app.remediation.sca_bumper import propose_sca_bump
from app.remediation.validator import run_project_tests, validate_patch
from app.worker.celery_app import celery_app

log = structlog.get_logger()


@celery_app.task(bind=True, name="mendra.scan_repository")
def scan_repository_task(
    self,
    repository_id: str,
    repo_url: str,
    commit_sha: str,
    branch: str,
    triggered_by: str = "manual",
    received_at: str | None = None,
    scan_run_id: str | None = None,
    mr_context: dict | None = None,
) -> dict:
    """Clone repo at commit_sha, run all three engines in parallel, persist findings.

    mr_context: optional {gitlab_project_id, merge_request_iid} — triggers VCS comment publication.
    received_at: ISO-8601 timestamp captured by the webhook handler before
    enqueue. Used as the cycle-time anchor (thesis §3.4); if omitted (manual
    triggers, backfills), the ScanRun's started_at is used instead.
    scan_run_id: optional pre-existing ScanRun created by the webhook (item 6).
    When provided, the task promotes it from `queued` to `running`. When
    omitted (manual triggers, legacy callers, tests), it creates a new one
    inline — preserves backward compatibility.
    """

    if scan_run_id is not None:
        _start_queued_scan_run(scan_run_id)
    else:
        scan_run_id = _create_scan_run(
            repository_id, commit_sha, branch, triggered_by, received_at=received_at,
        )

    tmpdir = tempfile.mkdtemp(prefix="mendra_scan_")
    try:
        _clone(repo_url, tmpdir, commit_sha, repository_id=repository_id)
        with get_session() as session:
            repo = session.get(Repository, repository_id)
            config = repo.configuration if repo else None
            sast_enabled = config.scan_sast_enabled if config else True
            sca_enabled = config.scan_sca_enabled if config else True
        results = _run_engines_parallel(tmpdir, sast_enabled=sast_enabled, sca_enabled=sca_enabled)
        counts = _persist_all(scan_run_id, repository_id, results, repo_path=tmpdir)

        patch_counts = _remediate_findings(scan_run_id, repository_id, tmpdir)

        validation_counts = _validate_and_decide(scan_run_id, tmpdir)

        publish_counts = _publish_patches_as_prs(
            scan_run_id, repository_id, commit_sha, mr_context, repo_path=tmpdir,
        )

        _complete_scan_run(scan_run_id, sum(counts.values()))

        total = sum(counts.values())
        log.info("scan.completed", scan_run_id=scan_run_id, totals=counts,
                 patches=patch_counts, validation=validation_counts, published=publish_counts)

        if mr_context and total > 0:
            _publish_to_mr(scan_run_id, mr_context)

        return {
            "scan_run_id": scan_run_id,
            "finding_counts": counts,
            "patch_counts": patch_counts,
            "validation_counts": validation_counts,
            "publish_counts": publish_counts,
            "total": total,
        }

    except Exception as exc:
        _fail_scan_run(scan_run_id, str(exc))
        log.error("scan.failed", scan_run_id=scan_run_id, error=str(exc))
        raise

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── engine fan-out ───────────────────────────────────────────────────────────


def _run_engines_parallel(
    path: str,
    sast_enabled: bool = True,
    sca_enabled: bool = True,
) -> dict[str, Any]:
    """Run Semgrep, Trivy and Gitleaks concurrently. An engine failure does not abort the others.

    Settings UI exposes two toggles: SAST (Semgrep + Gitleaks, both code-level) and
    SCA (Trivy, dependencies). A disabled engine returns the engine's empty shape so
    downstream `_persist_all` keeps working without special casing."""
    tasks: dict[str, Any] = {}
    if sast_enabled:
        tasks["semgrep"] = lambda: semgrep_engine.run_semgrep(path)
        # Classify current (patchable) vs history-only (needs rotation, not a patch)
        tasks["gitleaks"] = lambda: gitleaks_engine.classify_history_only(path)
    if sca_enabled:
        tasks["trivy"] = lambda: trivy_engine.run_trivy(path)

    results: dict[str, Any] = {"semgrep": [], "trivy": {}, "gitleaks": []}
    if not tasks:
        log.info("engines.all_disabled")
        return results

    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut, name in futures.items():
            try:
                results[name] = fut.result()
            except Exception as exc:
                log.error("engine.failed", engine=name, error=str(exc))
    return results


# ── persistence ──────────────────────────────────────────────────────────────


def _persist_all(
    scan_run_id: str,
    repository_id: str,
    results: dict[str, Any],
    repo_path: str | None = None,
) -> dict[str, int]:
    counts = {"semgrep": 0, "trivy": 0, "gitleaks": 0}

    with get_session() as session:
        known = _load_open_findings(session, repository_id)
        seen_fingerprints: set[str] = set()

        # Semgrep
        for raw in results.get("semgrep") or []:
            f = semgrep_engine.parse_finding(raw, scan_run_id, repository_id, repo_path=repo_path)
            if _dedup_or_touch(session, f, known, seen_fingerprints):
                continue
            session.add(f)
            session.flush()
            log_event(session, "finding", f.id, "finding_created", {
                "rule_id": f.rule_id, "severity": f.severity.value,
                "engine": FindingEngine.semgrep.value,
            })
            counts["semgrep"] += 1

        # Trivy — create Dependency rows deduplicated per manifest+name+version
        dep_cache: dict[tuple[str, str, str], Dependency] = {}
        for vuln in trivy_engine.iter_vulnerabilities(results.get("trivy") or {}):
            key = (vuln.get("_target", ""), vuln.get("PkgName", ""), vuln.get("InstalledVersion", ""))
            if key not in dep_cache:
                dep = trivy_engine.parse_dependency(vuln)
                session.add(dep)
                session.flush()
                dep_cache[key] = dep
            dep = dep_cache[key]
            f = trivy_engine.parse_finding(
                vuln, scan_run_id, repository_id, dep.id, repo_root=repo_path,
            )
            if _dedup_or_touch(session, f, known, seen_fingerprints):
                continue
            session.add(f)
            session.flush()
            log_event(session, "finding", f.id, "finding_created", {
                "rule_id": f.rule_id, "severity": f.severity.value,
                "engine": FindingEngine.trivy.value, "package": dep.name,
            })
            counts["trivy"] += 1

        # Gitleaks
        for raw in results.get("gitleaks") or []:
            f = gitleaks_engine.parse_finding(raw, scan_run_id, repository_id)
            if _dedup_or_touch(session, f, known, seen_fingerprints):
                continue
            session.add(f)
            session.flush()
            log_event(session, "finding", f.id, "finding_created", {
                "rule_id": f.rule_id, "severity": f.severity.value,
                "engine": FindingEngine.gitleaks.value,
            })
            counts["gitleaks"] += 1

        # Auto-resolve: open findings whose fingerprint was NOT seen in this
        # scan are no longer present in the codebase — mark them resolved.
        scan_run = session.get(ScanRun, scan_run_id)
        if scan_run:
            _auto_resolve_missing(session, repository_id, scan_run.branch, seen_fingerprints)

        session.commit()
    return counts


def _load_open_findings(session: Session, repository_id: str) -> dict[str, Finding]:
    """Map fingerprint → existing open Finding for this repo."""
    rows = (
        session.query(Finding)
        .filter(
            Finding.repository_id == repository_id,
            Finding.fingerprint.isnot(None),
            Finding.state.in_([FindingState.pending, FindingState.referred_to_review]),
        )
        .all()
    )
    return {f.fingerprint: f for f in rows}


def _dedup_or_touch(
    session: Session, finding: Finding,
    known: dict[str, Finding], seen: set[str],
) -> bool:
    """If this fingerprint already has an open finding, touch its updated_at
    and return True (skip creation). Also deduplicates within the same scan."""
    if not finding.fingerprint:
        return False
    seen.add(finding.fingerprint)
    existing = known.get(finding.fingerprint)
    if existing:
        existing.updated_at = datetime.now(timezone.utc)
        log.info("finding.dedup_touched", fingerprint=finding.fingerprint,
                 file=finding.file_path, rule=finding.rule_id)
        return True
    return False


def _auto_resolve_missing(
    session: Session, repository_id: str, branch: str, seen: set[str],
) -> None:
    """Resolve open findings on this branch whose fingerprint was not seen.
    Only applies to findings created from scans of the same branch — a
    feature-branch scan must not resolve findings from main."""
    stale = (
        session.query(Finding)
        .join(ScanRun, Finding.scan_run_id == ScanRun.id)
        .filter(
            Finding.repository_id == repository_id,
            Finding.fingerprint.isnot(None),
            Finding.state.in_([FindingState.pending, FindingState.referred_to_review]),
            ScanRun.branch == branch,
            Finding.fingerprint.notin_(seen) if seen else True,
        )
        .all()
    )
    for f in stale:
        f.state = FindingState.resolved
        log.info("finding.auto_resolved", finding_id=f.id,
                 fingerprint=f.fingerprint, branch=branch)


# ── RF-LLM-01 remediation ────────────────────────────────────────────────────


def _remediate_findings(scan_run_id: str, repository_id: str, repo_path: str) -> dict[str, int]:
    """RF-GATE-01 → RF-SAST-02 context extraction → RF-LLM-01 patch generation.
    Returns {proposed, discarded} counts. Does not run VAL-01 / VAL-02 (Increment 4)."""
    counts = {"proposed": 0, "discarded": 0}

    # Pre-compute "active fingerprints" for this repo in one query. The set is
    # small (at most a few dozen in-flight patches per repo) so loading it once
    # and checking in-memory is faster than N round-trips inside the loop.
    active_fingerprints: dict[str, str] = {}  # fingerprint → canonical patch_id
    with get_session() as session:
        repo = session.get(Repository, repository_id)
        sr = session.get(ScanRun, scan_run_id)
        config = repo.configuration if repo else None
        findings = list(sr.findings) if sr else []
        # Force every attribute we'll read later to be fully loaded, then detach
        # from the session so the per-finding LLM loop can run without holding
        # a DB connection across each inference call.
        for f in findings:
            _ = (f.id, f.severity, f.engine, f.file_path, f.start_line, f.end_line,
                 f.cwe_id, f.cwe_name, f.rule_id, f.message, f.language,
                 f.fingerprint,
                 dict(f.raw_output) if f.raw_output else {})
        if config:
            _ = (config.severity_threshold,
                 list(config.exclusion_paths or []),
                 list(config.excluded_rules or []),
                 config.output_language,
                 config.few_shot_count,
                 config.model_override,
                 config.project_context,
                 config.project_context_budget)

        active_fingerprints = _load_active_fingerprints(session, repository_id)
        false_positive_fingerprints = {
            fp for (fp,) in session.query(Finding.fingerprint).filter(
                Finding.repository_id == repository_id,
                Finding.state == FindingState.false_positive,
                Finding.fingerprint.isnot(None),
            )
        }
        session.expunge_all()

    # RF-LLM-01: honor the per-repo output language. Falls back to english
    # when there is no Configuration row yet (fresh repo). The user_template
    # already interpolates this; we were just never passing it.
    output_language = (config.output_language or "english") if config else "english"
    # Chapter VI ablation variables surfaced as per-repo config. Defaults match
    # the ablation winners from Inc 6; a repo can tighten them (more examples,
    # bigger model) without affecting other tenants.
    few_shot_n = (config.few_shot_count if config and config.few_shot_count is not None else 1)
    llm_model_for_repo = (config.model_override if config and config.model_override else None)
    # Per-repo sampling overrides (NULL in config = keep the deployment default,
    # so inference_options falls back to settings.llm_temperature/llm_top_p).
    repo_sampling: dict = {}
    if config:
        if config.llm_temperature is not None:
            repo_sampling["temperature"] = config.llm_temperature
        if config.llm_top_p is not None:
            repo_sampling["top_p"] = config.llm_top_p
    project_context_budget = (
        config.project_context_budget if config and config.project_context else None
    )

    kept, skipped_reasons = partition_findings(findings, config)
    log.info("remediation.gate", total=len(findings), kept=len(kept),
             skipped=len(skipped_reasons), active_fingerprints=len(active_fingerprints))
    _persist_skip_reasons(kept, skipped_reasons)

    for finding in kept:
        # RF-GATE-01: a reviewer already ruled this code a false positive.
        if finding.fingerprint in false_positive_fingerprints:
            _mark_repeat_false_positive(finding.id)
            continue

        # RF-GATE-01: skip LLM inference if we already have an in-flight patch
        # for the same bug (another scan on an unmerged commit, or a reviewer
        # hasn't acted on `needs_review` yet). This prevents duplicate MRs and
        # duplicate review workload.
        if finding.fingerprint and finding.fingerprint in active_fingerprints:
            previous_patch_id = active_fingerprints[finding.fingerprint]
            _save_duplicate(finding, previous_patch_id)
            counts["discarded"] += 1
            continue

        # Secrets that only exist in commit history cannot be "patched" — the
        # code already does not contain them. The only valid remediation is to
        # rotate the leaked credential upstream (git-filter-repo + rotate the
        # key in the provider). Record this as an abstention with the specific
        # reason so the dashboard can surface it; never send to the LLM.
        if finding.history_only:
            _save_rotation_needed(finding)
            counts["discarded"] += 1
            continue

        if finding.engine == FindingEngine.trivy:
            patch_dto = propose_sca_bump(finding, repo_path)
            unit_start = finding.start_line or 0
            unit_end = finding.end_line or 0
            source = "sca_bumper"
            original_unit = _slice_original_unit(repo_path, finding.file_path, unit_start, unit_end)
        else:
            from app.remediation.few_shot import few_shot_block
            from app.remediation.redact import redact_secrets_for_llm
            try:
                unit = extract_target_unit(finding, repo_path)
            except ContextTooLarge as exc:
                _save_discarded(finding.id, f"context: {exc}", telemetry=_pre_llm_telemetry(
                    finding, exc.unit, repo_path, scan_run_id, few_shot_block(few_shot_n),
                    output_language, project_context_budget,
                ))
                counts["discarded"] += 1
                continue
            except FileNotFoundError as exc:
                _save_discarded(finding.id, f"context: {exc}", telemetry={
                    "run_id": scan_run_id, "discard_cause": "unit_not_extractable",
                })
                counts["discarded"] += 1
                continue
            except Exception as exc:
                log.error("context.unexpected_error", finding_id=finding.id, error=str(exc))
                _save_discarded(finding.id, f"context error: {exc}", telemetry={
                    "run_id": scan_run_id, "discard_cause": "unit_not_extractable",
                })
                counts["discarded"] += 1
                continue
            # Scrub exposed secret literals from what the LLM sees. Gitleaks
            # findings carry a real credential in the file; we persist it
            # masked, but the LLM would otherwise get it in cleartext inside
            # the target unit. Invariant 6 + minimising blast radius.
            prompt_unit = redact_secrets_for_llm(unit.text, unit.start_line, finding)
            project_ctx = _project_context(finding, repo_path, unit, project_context_budget)
            patch_dto = propose_patch(
                finding, prompt_unit,
                few_shot_examples=few_shot_block(few_shot_n),
                output_language=output_language,
                model=llm_model_for_repo,
                options_override=(repo_sampling or None),
                project_context=project_ctx.text,
                run_id=scan_run_id,
            )
            patch_dto.telemetry.update(unit_kind=unit.kind, project_context=project_ctx.report)
            unit_start = unit.start_line
            unit_end = unit.end_line
            source = "llm"
            original_unit = unit.text

        _save_patch(finding.id, patch_dto, unit_start, unit_end, source=source,
                    original_unit=original_unit)
        counts["proposed" if patch_dto.can_fix else "discarded"] += 1

    return counts


def _persist_skip_reasons(kept: list[Finding], skipped_reasons: dict[str, str]) -> None:
    """Record why RF-GATE-01 dropped each finding so the UI can explain a bare
    "No patch". Kept findings are cleared in case a prior scan had skipped them."""
    with get_session() as session:
        for finding_id, reason in skipped_reasons.items():
            session.query(Finding).filter(Finding.id == finding_id).update(
                {"remediation_skip_reason": reason}, synchronize_session=False
            )
        kept_ids = [f.id for f in kept]
        if kept_ids:
            session.query(Finding).filter(Finding.id.in_(kept_ids)).update(
                {"remediation_skip_reason": None}, synchronize_session=False
            )
        session.commit()


def _save_patch(
    finding_id: str,
    patch_dto,
    unit_start: int,
    unit_end: int,
    source: str = "llm",
    original_unit: str | None = None,
) -> None:
    with get_session() as session:
        # Snapshot the Finding's fingerprint onto the Patch so the gate can
        # detect duplicates without joining through scan_run (which may expire).
        finding_fp = None
        f = session.get(Finding, finding_id)
        if f is not None:
            finding_fp = f.fingerprint
        p = Patch(
            finding_id=finding_id,
            can_fix=patch_dto.can_fix,
            cwe=patch_dto.cwe,
            explanation=patch_dto.explanation,
            fixed_code=patch_dto.fixed_code,
            change_summary=patch_dto.change_summary,
            confidence=patch_dto.confidence,
            residual_risk=patch_dto.residual_risk,
            unit_start_line=unit_start,
            unit_end_line=unit_end,
            original_unit=original_unit,
            state=PatchState.proposed if patch_dto.can_fix else PatchState.discarded,
            llm_model=settings.llm_model if source == "llm" else "sca_bumper",
            finding_fingerprint=finding_fp,
            prompt_tokens=getattr(patch_dto, "prompt_tokens", None),
        )
        session.add(p)
        session.flush()
        log_event(session, "patch", p.id, "patch_proposed", {
            "finding_id": finding_id,
            "can_fix": patch_dto.can_fix,
            "confidence": patch_dto.confidence,
            "cwe": patch_dto.cwe,
            "source": source,
        })
        if getattr(patch_dto, "telemetry", None):
            log_event(session, "patch", p.id, "llm_invocation", {
                "finding_id": finding_id, **patch_dto.telemetry,
            })
        session.commit()


def _project_context(
    finding: Finding, repo_path: str, unit: TargetUnit, budget: int | None
) -> ProjectContext:
    """RF-LLM-01 project block, or an empty one when the repo has it off.
    A failure here degrades to no block: the finding still goes to the LLM."""
    if budget is None:
        return ProjectContext("", {"enabled": False})
    try:
        ctx = build_project_context(finding, repo_path, unit, budget)
    except Exception as exc:
        log.warning("project_context.failed", finding_id=finding.id, error=str(exc))
        return ProjectContext("", {"enabled": True, "error": str(exc)[:300]})
    ctx.report["enabled"] = True
    return ctx


def _pre_llm_telemetry(
    finding: Finding,
    unit: TargetUnit | None,
    repo_path: str,
    run_id: str,
    few_shot_examples: str,
    output_language: str,
    project_context_budget: int | None,
) -> dict[str, Any]:
    """What the prompt of a finding discarded before the LLM would have
    cost. Telemetry only; any failure leaves just the cause."""
    from app.remediation.redact import redact_secrets_for_llm

    telemetry: dict[str, Any] = {"run_id": run_id, "discard_cause": "exceeds_window"}
    if unit is None:
        return telemetry
    try:
        project_ctx = _project_context(finding, repo_path, unit, project_context_budget)
        measured = measure_prompt(
            finding, redact_secrets_for_llm(unit.text, unit.start_line, finding),
            few_shot_examples, output_language, project_ctx.text,
        )
    except Exception as exc:
        log.warning("telemetry.pre_llm_measure_failed", finding_id=finding.id, error=str(exc))
        return telemetry
    return {
        **telemetry, **measured,
        "tokens_needed": measured["prompt_tokens"],
        "unit_kind": unit.kind,
        "unit_lines": unit.end_line - unit.start_line + 1,
    }


def _slice_original_unit(repo_path: str, file_path: str, start_line: int, end_line: int) -> str | None:
    """Read lines [start_line, end_line] (1-indexed, inclusive) from the file.
    Used by the SCA path to snapshot the original manifest line being bumped,
    so the dashboard can render a diff after the tmpdir is cleaned up."""
    if start_line <= 0 or end_line <= 0 or start_line > end_line:
        return None
    try:
        full = Path(repo_path) / file_path
        if not full.exists():
            return None
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        start_idx = start_line - 1
        end_idx = end_line
        return "".join(lines[start_idx:end_idx])
    except Exception as exc:
        log.warning("original_unit.slice_failed", file=file_path, error=str(exc))
        return None


def _save_discarded(finding_id: str, reason: str, telemetry: dict[str, Any] | None = None) -> None:
    with get_session() as session:
        p = Patch(
            finding_id=finding_id,
            can_fix=False,
            cwe="",
            residual_risk=reason,
            state=PatchState.discarded,
            llm_model=settings.llm_model,
        )
        session.add(p)
        session.flush()
        log_event(session, "patch", p.id, "patch_discarded", {
            "finding_id": finding_id, "reason": reason, **(telemetry or {}),
        })
        session.commit()


_ROTATION_REASON = (
    "credential leaked in git history and must be rotated at the provider "
    "(and purged with git-filter-repo if required). Not patchable: the "
    "current working tree no longer contains the literal, so there is no "
    "code to rewrite."
)


def _save_rotation_needed(finding: Finding) -> None:
    """Record a non-remediable Patch for a history-only secret.

    The Patch is marked discarded (so VAL-02 and the publisher skip it) but
    the residual_risk explains the real action: rotate the credential. The
    dashboard can distinguish it from other discards via the event payload.
    """
    with get_session() as session:
        p = Patch(
            finding_id=finding.id,
            can_fix=False,
            cwe=finding.cwe_id or "CWE-798",
            residual_risk=_ROTATION_REASON,
            state=PatchState.discarded,
            llm_model="",  # no model was asked
            change_summary="Rotate leaked credential (history-only)",
        )
        session.add(p)
        session.flush()
        log_event(session, "patch", p.id, "patch_rotation_needed", {
            "finding_id": finding.id,
            "rule_id": finding.rule_id,
            "file": finding.file_path,
        })
        # Also mark the Finding so the dashboard groups it under "awaiting
        # rotation" rather than "pending remediation".
        f = session.get(Finding, finding.id)
        if f is not None:
            f.state = FindingState.referred_to_review
        session.commit()


# ── RF-GATE-01 duplicate suppression ────────────────────────────────────────


def _load_active_fingerprints(session, repository_id: str) -> dict[str, str]:
    """Return {finding_fingerprint → canonical patch_id} for in-flight patches
    on this repo. "In-flight" = `needs_review` (awaiting a reviewer), `validated`
    (publisher task is about to open the MR) or `published` (MR open, not yet
    merged — we don't poll GitLab so we assume MR survives until a scan proves
    otherwise)."""
    rows = (
        session.query(Patch.finding_fingerprint, Patch.id)
        .join(Finding, Patch.finding_id == Finding.id)
        .filter(
            Finding.repository_id == repository_id,
            Patch.finding_fingerprint.isnot(None),
            Patch.state.in_((
                PatchState.needs_review,
                PatchState.validated,
                PatchState.published,
            )),
        )
        .order_by(Patch.created_at.desc())
        .all()
    )
    # If two patches share a fingerprint (shouldn't happen, but defensive) keep
    # the most recent one — ordering above makes `[0]` canonical.
    active: dict[str, str] = {}
    for fp, patch_id in rows:
        if fp and fp not in active:
            active[fp] = patch_id
    return active


def _mark_repeat_false_positive(finding_id: str) -> None:
    with get_session() as session:
        f = session.get(Finding, finding_id)
        if not f:
            return
        f.state = FindingState.false_positive
        log_event(session, "finding", finding_id, "finding_suppressed_false_positive", {})
        session.commit()


def _save_duplicate(finding: Finding, previous_patch_id: str) -> None:
    """Create a marker Patch for a finding whose bug already has an active
    patch chain. Keeps the Finding row (we still need to know the bug is
    present) but routes it to the existing patch instead of re-inferring."""
    with get_session() as session:
        p = Patch(
            finding_id=finding.id,
            can_fix=False,
            cwe=finding.cwe_id or "",
            residual_risk=f"duplicate of patch {previous_patch_id}; see that patch for the proposed fix",
            change_summary="duplicate (RF-GATE-01)",
            state=PatchState.discarded,
            llm_model="",
            finding_fingerprint=finding.fingerprint,
            superseded_by_patch_id=previous_patch_id,
        )
        session.add(p)
        session.flush()
        log_event(session, "patch", p.id, "patch_duplicate_suppressed", {
            "finding_id": finding.id,
            "fingerprint": finding.fingerprint,
            "canonical_patch_id": previous_patch_id,
            "rule_id": finding.rule_id,
        })
        f = session.get(Finding, finding.id)
        if f is not None:
            # Not an open finding of its own: the canonical one already carries
            # the patch, so lists and counts show the bug once.
            f.state = FindingState.duplicate
        session.commit()


# ── RF-VAL-01 + RF-GATE-02 + RF-VAL-02 ────────────────────────────────────


def _validate_and_decide(scan_run_id: str, repo_path: str) -> dict[str, int]:
    """For each Patch in state=proposed, run VAL-01 + GATE-02 and apply VAL-02."""
    counts = {"publish": 0, "publish_draft": 0, "discarded": 0}

    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if not sr:
            return counts
        pending: list[tuple[str, str, str, float, int, int]] = []
        for f in sr.findings:
            for p in f.patches:
                if p.state == PatchState.proposed and p.can_fix:
                    pending.append((p.id, f.id, p.fixed_code, p.confidence,
                                    p.unit_start_line, p.unit_end_line))
        session.expunge_all()

    if pending and settings.telemetry_test_suite:
        baseline = _log_test_suite(scan_run_id, "scan_run", scan_run_id, "test_suite_baseline",
                                   lambda: run_project_tests(
                                       repo_path, timeout_seconds=settings.test_suite_timeout_seconds))
    else:
        baseline = None

    for patch_id, finding_id, fixed_code, confidence, unit_start, unit_end in pending:
        with get_session() as session:
            finding = session.get(Finding, finding_id)
            repo = session.get(Repository, finding.repository_id)
            config = repo.configuration if repo else None
            _ = (finding.file_path, finding.start_line, finding.end_line,
                 finding.language, finding.engine, finding.rule_id, finding.raw_output)
            if config:
                _ = (config.confidence_threshold,)
            session.expunge_all()

        validation = validate_patch(finding, fixed_code, repo_path,
                                    unit_start_line=unit_start, unit_end_line=unit_end,
                                    run_tests=True)
        regression = check_regression(finding, fixed_code, repo_path,
                                      unit_start_line=unit_start, unit_end_line=unit_end)
        decision = decide(confidence, validation, regression, config)

        _apply_decision(patch_id, validation, regression, decision)

        # Logged after decide() on purpose: the suite result is telemetry and
        # must not be able to influence RF-VAL-02.
        if settings.telemetry_test_suite:
            _log_test_suite(scan_run_id, "patch", patch_id, "test_suite_result",
                            lambda: run_project_tests(
                                repo_path, finding, fixed_code, unit_start, unit_end,
                                timeout_seconds=settings.test_suite_timeout_seconds),
                            baseline_status=(baseline or {}).get("status"))

        if decision.decision == Decision.discard:
            counts["discarded"] += 1
        else:
            counts[decision.decision.value] += 1

    return counts


def _log_test_suite(
    run_id: str, entity_type: str, entity_id: str, event_type: str, run, **extra: Any
) -> dict[str, Any]:
    try:
        result = run()
    except Exception as exc:
        log.warning("telemetry.test_suite_failed", entity_id=entity_id, error=str(exc))
        result = {"status": "error", "error": str(exc)[:300]}
    with get_session() as session:
        log_event(session, entity_type, entity_id, event_type, {"run_id": run_id, **result, **extra})
        session.commit()
    return result


def _apply_decision(patch_id: str, validation, regression, decision_result) -> None:
    with get_session() as session:
        p = session.get(Patch, patch_id)
        if not p:
            return
        p.val01_compiles = validation.compiles
        p.val01_tests_pass = validation.tests_pass
        p.val01_error = validation.error
        p.gate02_rule_cleared = regression.rule_cleared
        p.gate02_diff_in_scope = regression.diff_in_scope
        p.gate02_out_of_scope_paths = regression.out_of_scope_paths or []

        if decision_result.decision == Decision.discard:
            p.state = PatchState.rejected
        else:
            # Transient for both publish and publish_draft: the publisher task
            # promotes this to `published` (or falls back to `needs_review` if
            # opening the MR fails) within the same scan run.
            p.state = PatchState.validated

        log_event(session, "patch", patch_id, "decision_resolved", {
            "decision": decision_result.decision.value,
            "reasons": decision_result.reasons,
            "weak_signal": decision_result.weak_signal,
            "val01_compiles": validation.compiles,
            "val01_tests_pass": validation.tests_pass,
            "gate02_rule_cleared": regression.rule_cleared,
            "gate02_diff_in_scope": regression.diff_in_scope,
        })
        session.commit()


# ── RF-PR-01: open a Pull Request per auto-publish-eligible patch ──────────


def _publish_patches_as_prs(
    scan_run_id: str,
    repository_id: str,
    commit_sha: str,
    mr_context: dict | None,
    repo_path: str,
) -> dict[str, int]:
    """Open a GitLab MR per logical group of publish / publish_draft Patches:
    - SCA (Trivy) patches are grouped by manifest file (Dependabot-style),
      one MR per manifest with all bumps combined; drafts get their own MR so
      a weak bump never drags a confident one into Draft.
    - SAST / secret patches each get their own MR (they are semantically distinct)."""
    counts = {"opened": 0, "skipped": 0, "failed": 0}

    if not mr_context or not mr_context.get("gitlab_project_id"):
        # Push-triggered scans have no MR to publish against. Hand the
        # approved patches to a human (RF-VAL-02) instead of leaving them in
        # the transient `validated` state, which the dashboard shows as
        # "publishing" forever.
        with get_session() as session:
            stranded = [
                p.id for p in session.query(Patch).join(Finding, Patch.finding_id == Finding.id)
                .filter(Finding.scan_run_id == scan_run_id, Patch.state == PatchState.validated)
            ]
        for patch_id in stranded:
            _mark_needs_review(patch_id, reason="scan has no merge request to publish against")
        counts["skipped"] = len(stranded)
        log.info("publish.skipped", reason="no mr_context", handed_to_review=len(stranded))
        return counts

    from app.vcs.gitlab import GitLabClient

    project_id = mr_context["gitlab_project_id"]
    client = GitLabClient()

    sca_by_file: dict[tuple[str, bool], list[dict]] = {}
    individual: list[dict] = []
    base_branch: str = ""

    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if not sr:
            return counts
        base_branch = sr.branch
        for f in sr.findings:
            for p in f.patches:
                if p.state != PatchState.validated or not p.can_fix:
                    continue
                event_decision = (
                    session.query(EventLog)
                    .filter_by(entity_type="patch", entity_id=p.id, event_type="decision_resolved")
                    .order_by(EventLog.created_at.desc()).first()
                )
                payload = event_decision.payload if event_decision else {}
                if payload.get("decision") not in (Decision.publish.value, Decision.publish_draft.value):
                    continue

                raw = f.raw_output or {}
                candidate = {
                    "draft": payload["decision"] == Decision.publish_draft.value,
                    "weak_signal": payload.get("weak_signal"),
                    "confidence": p.confidence,
                    "patch_id": p.id,
                    "file_path": f.file_path,
                    "fixed_code": p.fixed_code,
                    "change_summary": p.change_summary,
                    "explanation": p.explanation,
                    "unit_start": p.unit_start_line,
                    "unit_end": p.unit_end_line,
                    "cwe": p.cwe,
                    "rule_id": f.rule_id,
                    "pkg_name": raw.get("PkgName", ""),
                    "installed_version": raw.get("InstalledVersion", ""),
                    "fixed_version": raw.get("FixedVersion", ""),
                }
                if f.engine == FindingEngine.trivy:
                    sca_by_file.setdefault((f.file_path, candidate["draft"]), []).append(candidate)
                else:
                    individual.append(candidate)
        session.expunge_all()

    # SCA batches — one MR per manifest
    for (file_path, _), batch in sca_by_file.items():
        try:
            mr_iid = _publish_sca_batch(client, project_id, base_branch, file_path, batch, repo_path)
            for c in batch:
                _mark_published(c["patch_id"], mr_iid, draft=bool(c.get("draft")))
            counts["opened"] += 1
            log.info("publish.opened_sca_batch", file=file_path, count=len(batch), mr_iid=mr_iid)
        except Exception as exc:
            log.error("publish.batch_failed", file=file_path, error=str(exc))
            # RF-VAL-02: auto-publish failed → human must decide (retry via
            # endpoint or discard). Leaving in `validated` would strand them.
            for c in batch:
                _mark_needs_review(c["patch_id"], reason=f"auto-publish MR failed: {exc}")
            counts["failed"] += 1

    # Individual MRs for SAST/secrets
    for c in individual:
        try:
            mr_iid = _publish_individual_patch(client, project_id, base_branch, c, repo_path)
            _mark_published(c["patch_id"], mr_iid, draft=bool(c.get("draft")))
            counts["opened"] += 1
            log.info("publish.opened", patch_id=c["patch_id"], mr_iid=mr_iid)
        except Exception as exc:
            log.error("publish.failed", patch_id=c["patch_id"], error=str(exc))
            _mark_needs_review(c["patch_id"], reason=f"auto-publish MR failed: {exc}")
            counts["failed"] += 1

    return counts


def _publish_sca_batch(client, project_id, base_branch, file_path, batch, repo_path) -> int | None:
    """Combine all SCA patches for one manifest into a single MR."""
    import hashlib

    # Bytes, not read_text: universal-newline decoding would drop CRLF and the
    # MR would rewrite every line ending of a CRLF file.
    original = (Path(repo_path) / file_path).read_bytes().decode("utf-8", errors="replace")

    # Apply bumps in reverse line order so earlier splices never shift later line numbers
    patched = original
    for c in sorted(batch, key=lambda b: -b["unit_start"]):
        patched = apply_patch(patched, c["fixed_code"], c["unit_start"], c["unit_end"])

    file_slug = file_path.replace("/", "_").replace(".", "_")
    batch_hash = hashlib.sha256(
        ",".join(sorted(c["patch_id"] for c in batch)).encode()
    ).hexdigest()[:8]
    branch_name = f"mendra/sca-{file_slug}-{batch_hash}"
    commit_msg = f"Mendra: bump {len(batch)} vulnerable deps in {file_path}"

    body_lines = [
        f"## Mendra batched security fix for `{file_path}`",
        "",
        f"This Pull Request bumps **{len(batch)} vulnerable dependencies** to their fixed versions.",
        "",
        "| Package | Current | Fixed | CVE |",
        "|---------|---------|-------|-----|",
    ]
    for c in sorted(batch, key=lambda b: b["pkg_name"].lower()):
        body_lines.append(
            f"| `{c['pkg_name']}` | `{c['installed_version']}` | `{c['fixed_version']}` | {c['rule_id']} |"
        )
    body_lines += [
        "",
        "Each bump was deterministically generated from Trivy's `FixedVersion` field and validated "
        "by Mendra's deterministic gates (compile check, originating-rule re-run, diff-scope check). "
        "Human review is recommended before merging — version bumps can introduce breaking changes.",
    ]
    # Batches are homogeneous in draft-ness (see _publish_patches_as_prs).
    draft = bool(batch[0].get("draft"))
    description = "\n".join(([_draft_notice(batch[0])] if draft else []) + body_lines)

    mr = _commit_and_open_mr(
        client, project_id, branch_name, base_branch, commit_msg, file_path, patched,
        title=_mr_title(f"[Mendra] Bump {len(batch)} vulnerable deps in {file_path}", draft),
        description=description,
        labels=[_draft_label(batch[0])] if draft else None,
    )
    return mr.get("iid")


def _commit_and_open_mr(
    client, project_id, branch, base_branch, commit_message, file_path, file_content, **mr_fields,
) -> dict:
    """Branch names are deterministic per patch, so an attempt that created the
    branch but failed to open the MR left a branch every retry then collides
    with. Clear such an orphan first, and clean up after a failed MR open."""
    import httpx

    if not client.has_open_mr_from(project_id, branch):
        client.delete_branch(project_id, branch)
    client.create_commit_on_new_branch(
        project_id=project_id, branch=branch, start_branch=base_branch,
        commit_message=commit_message, file_path=file_path, file_content=file_content,
    )
    try:
        try:
            return client.open_merge_request(
                project_id=project_id, source_branch=branch, target_branch=base_branch, **mr_fields,
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code >= 500:
                raise
            # GitLab can reject an MR on a branch created a moment ago (seen
            # with several publishes in flight); one delayed retry clears it.
            time.sleep(2)
            return client.open_merge_request(
                project_id=project_id, source_branch=branch, target_branch=base_branch, **mr_fields,
            )
    except Exception:
        client.delete_branch(project_id, branch)
        raise


def _publish_individual_patch(client, project_id, base_branch, c, repo_path) -> int | None:
    """One SAST or secret patch → one MR (each is a semantically distinct change)."""
    original = (Path(repo_path) / c["file_path"]).read_bytes().decode("utf-8", errors="replace")
    spliced = apply_patch(original, c["fixed_code"], c["unit_start"], c["unit_end"])
    branch_name = f"mendra/fix-{c['patch_id'][:8]}"
    commit_msg = f"Mendra: {c['change_summary'] or 'security fix'}"
    draft = bool(c.get("draft"))
    description = _mr_description(c["explanation"], c["patch_id"])
    mr = _commit_and_open_mr(
        client, project_id, branch_name, base_branch, commit_msg, c["file_path"], spliced,
        title=_mr_title(f"[Mendra] {c['change_summary'] or 'security fix'}", draft),
        description=f"{_draft_notice(c)}\n\n{description}" if draft else description,
        labels=[_draft_label(c)] if draft else None,
    )
    return mr.get("iid")


DRAFT_LABEL = "mendra::baja-confianza"
# A reviewer opened a patch the gates discarded; kept apart from low-confidence
# drafts so the two populations can be filtered (and counted) separately.
OVERRIDE_LABEL = "mendra::pese-a-descarte"


def _draft_label(c: dict) -> str:
    return OVERRIDE_LABEL if c.get("override_reason") is not None else DRAFT_LABEL


def _mr_title(title: str, draft: bool) -> str:
    # GitLab marks an MR as Draft from this exact title prefix.
    return f"Draft: {title}" if draft else title


def _draft_notice(c: dict) -> str:
    if c.get("override_reason") is not None:
        return (
            "> **Abierto pese al descarte.** Mendra descartó este parche "
            f"({c['override_reason'] or 'sin motivo registrado'}) y el revisor "
            f"`{c.get('actor_username') or 'desconocido'}` lo abrió igual como Draft. "
            "Los controles automáticos no lo respaldan: revisalo con especial cuidado."
        )
    confidence = c.get("confidence")
    conf = f"{confidence:.2f}" if confidence is not None else "desconocida"
    if c.get("weak_signal") == WEAK_TESTS:
        why = f"el test asociado falla después de aplicar el parche (confianza del modelo: {conf})"
    else:
        why = f"la confianza del modelo ({conf}) quedó por debajo del umbral de publicación directa"
    return (
        f"> **Borrador por baja confianza.** Mendra abrió este MR como Draft porque {why}. "
        "Revisalo con más cuidado antes de marcarlo como listo."
    )


def _mr_description(explanation: str, patch_id: str) -> str:
    return (
        "## Mendra automated security fix\n\n"
        f"{explanation}\n\n"
        "---\n"
        f"Patch ID: `{patch_id}`  \n"
        "This Pull Request was proposed by Mendra and validated by its deterministic gates "
        "(compile check, originating-rule re-run, diff-scope check). It requires human approval "
        "before merging."
    )


def _mark_published(patch_id: str, mr_iid: int | None, draft: bool = False) -> None:
    with get_session() as session:
        p = session.get(Patch, patch_id)
        if not p:
            return
        p.state = PatchState.published
        p.published_mr_iid = mr_iid
        p.mr_draft = draft
        p.published_at = datetime.now(timezone.utc)
        log_event(session, "patch", patch_id, "patch_published", {"mr_iid": mr_iid, "draft": draft})
        session.commit()


def _mark_needs_review(patch_id: str, reason: str) -> None:
    """RF-VAL-02 fallback. Used when auto-publish fails: the patch stays
    actionable (a human can retry via POST /publish or dismiss via /discard)
    instead of silently stranding in `validated`."""
    with get_session() as session:
        p = session.get(Patch, patch_id)
        if not p:
            return
        p.state = PatchState.needs_review
        log_event(session, "patch", patch_id, "patch_needs_review", {"reason": reason})
        session.commit()


def _restore_patch_state(patch_id: str, state: PatchState, reason: str) -> None:
    with get_session() as session:
        p = session.get(Patch, patch_id)
        if not p:
            return
        p.state = state
        log_event(session, "patch", patch_id, "patch_override_publish_failed", {"reason": reason})
        session.commit()


# ── manual publish/discard task (triggered from the API endpoint) ───────────


@celery_app.task(bind=True, name="mendra.publish_single_patch")
def publish_single_patch_task(
    self,
    patch_id: str,
    actor_user_id: str | None = None,
    draft: bool = False,
    override_reason: str | None = None,
    actor_username: str | None = None,
    restore_state: str | None = None,
) -> dict:
    """RF-VAL-02 human-review path. Opens an MR for a single patch after a
    reviewer approved it via POST /api/v1/patches/{id}/publish.

    The endpoint flipped the state to `validated` synchronously (so a
    double-click is rejected by the DB). This task does the slow part
    (clone + GitLab API). On success → `published`; on failure → back to
    `needs_review`, or to `restore_state` when a reviewer was overriding a
    discard, so a failed override doesn't turn into a reviewable patch.
    """
    from app.vcs.gitlab import GitLabClient

    with get_session() as session:
        p = session.get(Patch, patch_id)
        if not p or p.state != PatchState.validated:
            log.warning("publish_single.unexpected_state",
                        patch_id=patch_id, state=(p.state.value if p else None))
            return {"opened": 0}
        finding = p.finding
        scan_run = finding.scan_run
        repo = scan_run.repository

        candidate = {
            "patch_id": p.id,
            "file_path": finding.file_path,
            "fixed_code": p.fixed_code,
            "change_summary": p.change_summary,
            "explanation": p.explanation,
            "unit_start": p.unit_start_line,
            "unit_end": p.unit_end_line,
            "cwe": p.cwe,
            "rule_id": finding.rule_id,
            "pkg_name": (finding.raw_output or {}).get("PkgName", ""),
            "installed_version": (finding.raw_output or {}).get("InstalledVersion", ""),
            "fixed_version": (finding.raw_output or {}).get("FixedVersion", ""),
            "draft": draft,
            "confidence": p.confidence,
            "override_reason": override_reason,
            "actor_username": actor_username,
        }
        base_branch = scan_run.branch
        is_sca = finding.engine == FindingEngine.trivy
        repo_url = repo.url
        repo_id_for_token = repo.id
        gitlab_project_id = repo.gitlab_project_id
        commit_sha = scan_run.commit_sha
        # The repo isn't on disk anymore; re-clone shallowly at the scan commit
        # so we can splice `fixed_code` back into the real file content before
        # posting it to GitLab (the LLM only ever saw the unit, never the file).
        session.expunge_all()

    def fail(reason: str) -> None:
        if restore_state:
            _restore_patch_state(patch_id, PatchState(restore_state), reason)
        else:
            _mark_needs_review(patch_id, reason=reason)

    if gitlab_project_id:
        project_id: int | str = gitlab_project_id
    else:
        # Repos registered before gitlab_project_id was persisted. The path must
        # be URL-encoded: GitLab reads `projects/group/repo` as nested routes.
        import re
        from urllib.parse import quote
        m = re.search(r"gitlab[^/]*/(.+?)(?:\.git)?$", repo_url)
        if not m:
            fail("repository URL not parseable for GitLab project id")
            return {"opened": 0}
        project_id = quote(m.group(1), safe="")

    from app.vcs.clone_url import strip_credentials, with_oauth_token

    client = GitLabClient()
    tmpdir = tempfile.mkdtemp(prefix="mendra-publish-")
    try:
        token = _lookup_clone_token(repo_id_for_token)
        auth_url = with_oauth_token(repo_url, token) if token else repo_url
        log.info("git.clone", url=strip_credentials(auth_url),
                 commit=commit_sha, authenticated=bool(token))
        git.Repo.clone_from(auth_url, tmpdir, depth=1, branch=base_branch)
        try:
            git.Repo(tmpdir).git.checkout(commit_sha)
        except Exception:
            pass
        try:
            if is_sca:
                mr_iid = _publish_sca_batch(client, project_id, base_branch,
                                            candidate["file_path"], [candidate], tmpdir)
            else:
                mr_iid = _publish_individual_patch(client, project_id, base_branch,
                                                   candidate, tmpdir)
            _mark_published(patch_id, mr_iid, draft=bool(candidate.get("draft")))
            log.info("publish_single.opened",
                     patch_id=patch_id, mr_iid=mr_iid, actor=actor_user_id)
            return {"opened": 1, "mr_iid": mr_iid}
        except Exception as exc:
            log.error("publish_single.failed", patch_id=patch_id, error=str(exc))
            fail(f"manual publish failed: {exc}")
            return {"opened": 0, "error": str(exc)}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── VCS publication ──────────────────────────────────────────────────────────


def _publish_to_mr(scan_run_id: str, mr_context: dict) -> None:
    from app.vcs.gitlab import GitLabClient

    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if not sr:
            return
        findings = list(sr.findings)
        discards = [
            (f, reason) for f in findings for p in f.patches
            if (reason := discard_reason(session, p)) is not None
        ]

        client = GitLabClient()
        body = _format_mr_comment(findings, discards)
        client.post_mr_note(
            project_id=mr_context["gitlab_project_id"],
            mr_iid=mr_context["merge_request_iid"],
            body=body,
        )
        log_event(session, "scan_run", scan_run_id, "mr_comment_posted", {
            "merge_request_iid": mr_context["merge_request_iid"],
            "finding_count": len(findings),
        })
        session.commit()
        log.info("mr.comment_posted", scan_run_id=scan_run_id, findings=len(findings))


def _format_mr_comment(findings: list[Finding], discards: list[tuple[Finding, str]] | None = None) -> str:
    by_engine: dict[str, list[Finding]] = {"semgrep": [], "trivy": [], "gitleaks": []}
    for f in findings:
        by_engine.setdefault(f.engine.value, []).append(f)

    lines = ["## Mendra security scan", ""]
    lines.append(f"Total findings: **{len(findings)}**  "
                 f"(SAST {len(by_engine['semgrep'])} · "
                 f"SCA {len(by_engine['trivy'])} · "
                 f"Secrets {len(by_engine['gitleaks'])})")
    lines.append("")

    for engine_name, label in (("semgrep", "SAST"), ("trivy", "SCA"), ("gitleaks", "Secrets")):
        items = by_engine.get(engine_name, [])
        if not items:
            continue
        lines.append(f"### {label} ({engine_name})")
        for f in items[:20]:
            loc = f"{f.file_path}:{f.start_line}" if f.start_line else f.file_path
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            lines.append(f"- **[{f.severity.value}]**{cwe} `{f.rule_id}` — {loc}")
            lines.append(f"  {f.message[:200]}")
        if len(items) > 20:
            lines.append(f"- …and {len(items) - 20} more")
        lines.append("")

    if discards:
        lines.append(f"### Descartados — sin MR ({len(discards)})")
        for f, reason in discards[:20]:
            loc = f"{f.file_path}:{f.start_line}" if f.start_line else f.file_path
            lines.append(f"- `{f.rule_id}` — {loc}: {reason[:200]}")
        if len(discards) > 20:
            lines.append(f"- …and {len(discards) - 20} more")
        lines.append("")

    lines.append("_Review each finding; auto-remediation lands in a follow-up PR when enabled._")
    return "\n".join(lines)


# ── scan-run lifecycle helpers ───────────────────────────────────────────────


def _create_scan_run(
    repository_id: str,
    commit_sha: str,
    branch: str,
    triggered_by: str,
    received_at: str | None = None,
) -> str:
    with get_session() as session:
        received_at_dt = _parse_iso(received_at)
        scan_run = ScanRun(
            repository_id=repository_id,
            commit_sha=commit_sha,
            branch=branch,
            triggered_by=triggered_by,
            status=ScanRunStatus.running,
            received_at=received_at_dt,
        )
        session.add(scan_run)
        session.flush()
        scan_run_id = scan_run.id
        log_event(session, "scan_run", scan_run_id, "scan_started", {
            "commit_sha": commit_sha, "branch": branch, "triggered_by": triggered_by,
            "received_at": received_at,
        })
        session.commit()
    return scan_run_id


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def create_queued_scan_run(
    session,
    repository_id: str,
    commit_sha: str,
    branch: str,
    triggered_by: str,
    received_at: datetime,
    target_branch: str | None = None,
) -> str:
    """RF-WHK: create a `queued` ScanRun from inside the webhook handler.

    Takes the request-scoped SQLAlchemy session (FastAPI's `Depends(get_db)`
    rather than opening its own, so tests that override `get_db` see the
    insert and so the webhook's DB operations all commit atomically together.

    This is the pre-task half of the lifecycle introduced by item 6. The
    webhook creates the row (with received_at captured BEFORE Celery pickup),
    and `scan_repository_task` later promotes it to `running`. The DB-level
    UniqueConstraint on (repository_id, commit_sha) raises IntegrityError if
    a second webhook races in with the same commit — the caller catches it
    and returns "already queued" idempotently.
    """
    scan_run = ScanRun(
        repository_id=repository_id,
        commit_sha=commit_sha,
        branch=branch,
        target_branch=target_branch,
        triggered_by=triggered_by,
        status=ScanRunStatus.queued,
        received_at=received_at,
        # started_at defaults to utcnow at insert time; it is overwritten
        # with the real pickup moment in _start_queued_scan_run below.
    )
    session.add(scan_run)
    session.flush()
    scan_run_id = scan_run.id
    log_event(session, "scan_run", scan_run_id, "scan_queued", {
        "commit_sha": commit_sha, "branch": branch, "triggered_by": triggered_by,
        "received_at": received_at.isoformat(),
    })
    session.commit()
    return scan_run_id


def delete_scan_run(session, scan_run_id: str) -> None:
    """Rollback helper: if Celery.delay() fails AFTER create_queued_scan_run,
    the webhook calls this to avoid leaving a ghost `queued` row forever."""
    sr = session.get(ScanRun, scan_run_id)
    if sr is not None:
        session.delete(sr)
        session.commit()


def _start_queued_scan_run(scan_run_id: str) -> None:
    """Called by the task when it picks up a webhook-created ScanRun. Promotes
    queued → running and stamps started_at with the real pickup moment."""
    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if sr is None:
            # Shouldn't happen in practice (we just created it), but guard
            # against a race with delete_scan_run from a rolled-back webhook.
            raise RuntimeError(f"ScanRun {scan_run_id} not found when starting")
        sr.status = ScanRunStatus.running
        sr.started_at = datetime.now(timezone.utc)
        log_event(session, "scan_run", scan_run_id, "scan_started", {
            "commit_sha": sr.commit_sha, "branch": sr.branch,
            "triggered_by": sr.triggered_by,
        })
        session.commit()


def _clone(repo_url: str, target_dir: str, commit_sha: str,
           repository_id: str | None = None) -> None:
    """Clone a repo. For private GitLab repos, injects a user's OAuth token
    into the URL (`oauth2:<token>@host`) so the clone can authenticate.

    The token is pulled from the first user that registered this Repository
    (the `user_repositories` join). Public repos still work when no user is
    linked — we just clone without credentials.

    Never logs the authenticated URL — only the sanitized version.
    """
    from app.vcs.clone_url import strip_credentials, with_oauth_token

    token = _lookup_clone_token(repository_id) if repository_id else None
    auth_url = with_oauth_token(repo_url, token) if token else repo_url
    log.info("git.clone", url=strip_credentials(auth_url), commit=commit_sha,
             authenticated=bool(token))
    repo = git.Repo.clone_from(auth_url, target_dir, no_single_branch=True)
    repo.git.checkout(commit_sha)


def _lookup_clone_token(repository_id: str) -> str | None:
    """Return the GitLab access token of a user authorized to clone this repo.

    Picks the most recently logged-in user that registered the repo; falls
    back to any linked user. Returns None if no user is linked yet (which
    means the repo was created out-of-band — only public clones will work)."""
    from sqlalchemy import select
    from app.models.user import User, user_repositories

    from app.core.gitlab_oauth import fresh_access_token

    with get_session() as session:
        user = session.execute(
            select(User)
            .join(user_repositories, user_repositories.c.user_id == User.id)
            .where(user_repositories.c.repository_id == repository_id)
            .order_by(User.last_login_at.desc().nulls_last())
            .limit(1)
        ).scalars().first()
        return fresh_access_token(session, user) if user else None


def _complete_scan_run(scan_run_id: str, finding_count: int) -> None:
    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if sr:
            sr.status = ScanRunStatus.completed
            sr.finished_at = datetime.now(timezone.utc)
            log_event(session, "scan_run", scan_run_id, "scan_completed", {
                "finding_count": finding_count,
            })
            session.commit()


def _fail_scan_run(scan_run_id: str, error: str) -> None:
    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if sr:
            sr.status = ScanRunStatus.failed
            sr.error_message = error
            sr.finished_at = datetime.now(timezone.utc)
            log_event(session, "scan_run", scan_run_id, "scan_failed", {"error": error})
            session.commit()
