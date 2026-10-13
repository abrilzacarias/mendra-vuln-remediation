import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import git
import structlog

from app.core.database import get_session
from app.core.telemetry import log_event
from app.engines import gitleaks as gitleaks_engine
from app.engines import semgrep as semgrep_engine
from app.engines import trivy as trivy_engine
from app.models.dependency import Dependency
from app.models.finding import Finding, FindingEngine
from app.models.scan_run import ScanRun, ScanRunStatus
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
    mr_context: dict | None = None,
) -> dict:
    """Clone repo at commit_sha, run all three engines in parallel, persist findings.

    mr_context: optional {gitlab_project_id, merge_request_iid} — triggers VCS comment publication.
    """

    scan_run_id = _create_scan_run(repository_id, commit_sha, branch, triggered_by)

    tmpdir = tempfile.mkdtemp(prefix="mendra_scan_")
    try:
        _clone(repo_url, tmpdir, commit_sha)
        results = _run_engines_parallel(tmpdir)
        counts = _persist_all(scan_run_id, repository_id, results)
        _complete_scan_run(scan_run_id, sum(counts.values()))

        total = sum(counts.values())
        log.info("scan.completed", scan_run_id=scan_run_id, totals=counts)

        if mr_context and total > 0:
            _publish_to_mr(scan_run_id, mr_context)

        return {"scan_run_id": scan_run_id, "finding_counts": counts, "total": total}

    except Exception as exc:
        _fail_scan_run(scan_run_id, str(exc))
        log.error("scan.failed", scan_run_id=scan_run_id, error=str(exc))
        raise

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── engine fan-out ───────────────────────────────────────────────────────────


def _run_engines_parallel(path: str) -> dict[str, Any]:
    """Run Semgrep, Trivy and Gitleaks concurrently. An engine failure does not abort the others."""
    tasks = {
        "semgrep": lambda: semgrep_engine.run_semgrep(path),
        "trivy": lambda: trivy_engine.run_trivy(path),
        "gitleaks": lambda: gitleaks_engine.run_gitleaks(path),
    }
    results: dict[str, Any] = {"semgrep": [], "trivy": {}, "gitleaks": []}
    with ThreadPoolExecutor(max_workers=3) as pool:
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
) -> dict[str, int]:
    counts = {"semgrep": 0, "trivy": 0, "gitleaks": 0}

    with get_session() as session:
        # Semgrep
        for raw in results.get("semgrep") or []:
            f = semgrep_engine.parse_finding(raw, scan_run_id, repository_id)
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
            f = trivy_engine.parse_finding(vuln, scan_run_id, repository_id, dep.id)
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
            session.add(f)
            session.flush()
            log_event(session, "finding", f.id, "finding_created", {
                "rule_id": f.rule_id, "severity": f.severity.value,
                "engine": FindingEngine.gitleaks.value,
            })
            counts["gitleaks"] += 1

        session.commit()
    return counts


# ── VCS publication ──────────────────────────────────────────────────────────


def _publish_to_mr(scan_run_id: str, mr_context: dict) -> None:
    from app.vcs.gitlab import GitLabClient

    with get_session() as session:
        sr = session.get(ScanRun, scan_run_id)
        if not sr:
            return
        findings = list(sr.findings)

        client = GitLabClient()
        body = _format_mr_comment(findings)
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


def _format_mr_comment(findings: list[Finding]) -> str:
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

    lines.append("_Review each finding; auto-remediation lands in a follow-up PR when enabled._")
    return "\n".join(lines)


# ── scan-run lifecycle helpers ───────────────────────────────────────────────


def _create_scan_run(repository_id: str, commit_sha: str, branch: str, triggered_by: str) -> str:
    with get_session() as session:
        scan_run = ScanRun(
            repository_id=repository_id,
            commit_sha=commit_sha,
            branch=branch,
            triggered_by=triggered_by,
            status=ScanRunStatus.running,
        )
        session.add(scan_run)
        session.flush()
        scan_run_id = scan_run.id
        log_event(session, "scan_run", scan_run_id, "scan_started", {
            "commit_sha": commit_sha, "branch": branch, "triggered_by": triggered_by,
        })
        session.commit()
    return scan_run_id


def _clone(repo_url: str, target_dir: str, commit_sha: str) -> None:
    log.info("git.clone", url=repo_url, commit=commit_sha)
    repo = git.Repo.clone_from(repo_url, target_dir, no_single_branch=True)
    repo.git.checkout(commit_sha)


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
