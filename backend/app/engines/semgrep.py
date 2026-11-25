import json
import re
import subprocess
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings
from app.core.cwe import cwe_display_name
from app.models.finding import Finding, FindingEngine, FindingSeverity

log = structlog.get_logger()

_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "ERROR": FindingSeverity.high,
    "WARNING": FindingSeverity.medium,
    "INFO": FindingSeverity.info,
    "CRITICAL": FindingSeverity.critical,
    "HIGH": FindingSeverity.high,
    "MEDIUM": FindingSeverity.medium,
    "LOW": FindingSeverity.low,
}


def run_semgrep(
    repo_path: str | Path,
    include_path: str | None = None,
) -> list[dict[str, Any]]:
    """RF-SAST-01: invoke Semgrep CLI and return raw finding dicts.

    `include_path` restricts the scan to a single file (relative to
    `repo_path`). GATE-02 uses this to re-run only the originating rule
    on the specific file instead of re-scanning the whole repo per patch
    — turns an O(repo) call into O(single file), typically 10-50x faster.
    """
    repo_path = Path(repo_path)

    # settings.semgrep_rules may be a single pack ("p/owasp-top-ten") or a
    # whitespace-separated list ("p/python p/javascript p/typescript") so a
    # polyglot repo can be scanned by multiple language packs in one call.
    # Semgrep's --config flag is additive when passed multiple times.
    rulesets = settings.semgrep_rules.split()
    cmd = ["semgrep"]
    for rs in rulesets:
        cmd.extend(["--config", rs])
    cmd.extend(["--json", "--quiet", "--no-git-ignore"])
    if include_path:
        cmd.extend(["--include", include_path])
    cmd.append(str(repo_path))

    log.info("semgrep.start", path=str(repo_path), rules=settings.semgrep_rules,
             scoped_to=include_path or "(whole repo)")

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=settings.semgrep_timeout_seconds,
    )

    # semgrep exits 0 (no findings) or 1 (findings found) on success; anything else is an error
    if result.returncode not in (0, 1):
        log.error("semgrep.error", returncode=result.returncode, stderr=result.stderr[:500])
        raise RuntimeError(f"Semgrep exited {result.returncode}: {result.stderr[:200]}")

    data = json.loads(result.stdout)
    findings = data.get("results", [])
    log.info("semgrep.done", finding_count=len(findings))
    return findings


def parse_finding(
    raw: dict[str, Any],
    scan_run_id: str,
    repository_id: str,
    repo_path: str | Path | None = None,
) -> Finding:
    """Map a raw Semgrep result dict to a Finding ORM instance.

    repo_path is used to compute the RF-GATE-01 fingerprint (AST walk to find
    the enclosing symbol). When unavailable, the fingerprint falls back to a
    coarse line-bucket; it still enables duplicate detection, just with slightly
    coarser resolution.
    """
    from app.engines.fingerprint import semgrep_fingerprint

    if repo_path is not None:
        raw = _relative_to_repo(raw, Path(repo_path))
    extra = raw.get("extra", {})
    meta = extra.get("metadata", {})

    cwe_id = _extract_cwe_id(meta)
    return Finding(
        scan_run_id=scan_run_id,
        repository_id=repository_id,
        engine=FindingEngine.semgrep,
        rule_id=raw.get("check_id", ""),
        cwe_id=cwe_id,
        cwe_name=_extract_cwe_name(meta) or cwe_display_name(cwe_id),
        severity=_normalize_severity(extra.get("severity", "INFO")),
        message=extra.get("message", ""),
        file_path=raw.get("path", ""),
        start_line=raw.get("start", {}).get("line", 0),
        end_line=raw.get("end", {}).get("line", 0),
        language=extra.get("language") or extra.get("lang") or _language_from_path(raw.get("path", "")),
        raw_output=raw,
        fingerprint=semgrep_fingerprint(raw, repo_path),
    )


def _relative_to_repo(raw: dict[str, Any], repo_path: Path) -> dict[str, Any]:
    """Semgrep echoes back the absolute scan-dir path. Every consumer joins
    `repo_root / finding.file_path` against a *different* checkout (validator
    scratch copy, GATE-02 re-run, publish re-clone, GitLab commit API), and the
    fingerprint must be stable across scan dirs — so store it repo-relative."""
    p = raw.get("path", "")
    try:
        rel = Path(p).resolve().relative_to(repo_path.resolve()).as_posix()
    except (ValueError, OSError):
        return raw
    return {**raw, "path": rel}


# Semgrep's JSON output carries no language field; without one the RF-VAL-01
# compile check is skipped.
_EXT_LANGUAGE = {
    ".py": "python",
    ".ts": "typescript", ".tsx": "typescript",
    ".js": "javascript", ".jsx": "javascript",
}


def _language_from_path(path: str) -> str | None:
    return _EXT_LANGUAGE.get(Path(path).suffix.lower())


def _extract_cwe_id(metadata: dict[str, Any]) -> str | None:
    cwe = metadata.get("cwe")
    if not cwe:
        return None
    entry = cwe[0] if isinstance(cwe, list) else cwe
    m = re.match(r"(CWE-\d+)", str(entry))
    return m.group(1) if m else str(entry)


def _extract_cwe_name(metadata: dict[str, Any]) -> str | None:
    cwe = metadata.get("cwe")
    if not cwe:
        return None
    entry = cwe[0] if isinstance(cwe, list) else cwe
    m = re.match(r"CWE-\d+:\s*(.*)", str(entry))
    return m.group(1).strip() if m else None


def _normalize_severity(semgrep_severity: str) -> FindingSeverity:
    return _SEVERITY_MAP.get(semgrep_severity.upper(), FindingSeverity.info)
