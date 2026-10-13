import json
import re
import subprocess
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings
from app.models.dependency import Dependency
from app.models.finding import Finding, FindingEngine, FindingSeverity

log = structlog.get_logger()

_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "CRITICAL": FindingSeverity.critical,
    "HIGH": FindingSeverity.high,
    "MEDIUM": FindingSeverity.medium,
    "LOW": FindingSeverity.low,
    "UNKNOWN": FindingSeverity.info,
}


def run_trivy(repo_path: str | Path) -> dict[str, Any]:
    """RF-SCA-01: invoke Trivy filesystem scan and return raw JSON output."""
    repo_path = Path(repo_path)

    cmd = [
        "trivy",
        "fs",
        "--format", "json",
        "--scanners", "vuln",
        "--timeout", "15m",  # Trivy's own internal timeout; survives slow DB refreshes
        "--quiet",
        str(repo_path),
    ]

    log.info("trivy.start", path=str(repo_path))

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=settings.trivy_timeout_seconds,
    )

    if result.returncode != 0:
        log.error("trivy.error", returncode=result.returncode, stderr=result.stderr[:500])
        raise RuntimeError(f"Trivy exited {result.returncode}: {result.stderr[:200]}")

    data = json.loads(result.stdout) if result.stdout else {}
    vuln_count = sum(len(r.get("Vulnerabilities") or []) for r in data.get("Results") or [])
    log.info("trivy.done", vulnerability_count=vuln_count)
    return data


def iter_vulnerabilities(trivy_output: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten Trivy's nested Results[].Vulnerabilities[] into a list, each tagged with the target."""
    flat: list[dict[str, Any]] = []
    for result in trivy_output.get("Results") or []:
        target = result.get("Target", "")
        ecosystem = result.get("Type", "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            flat.append({**vuln, "_target": target, "_ecosystem": ecosystem})
    return flat


def parse_dependency(vuln: dict[str, Any]) -> Dependency:
    return Dependency(
        name=vuln.get("PkgName", ""),
        version=vuln.get("InstalledVersion", ""),
        ecosystem=vuln.get("_ecosystem", "unknown"),
        manifest_path=vuln.get("_target", ""),
        fixed_version=vuln.get("FixedVersion"),
    )


def parse_finding(
    vuln: dict[str, Any],
    scan_run_id: str,
    repository_id: str,
    dependency_id: str,
) -> Finding:
    cwe_id = _first_cwe(vuln.get("CweIDs") or [])
    return Finding(
        scan_run_id=scan_run_id,
        repository_id=repository_id,
        dependency_id=dependency_id,
        engine=FindingEngine.trivy,
        rule_id=vuln.get("VulnerabilityID", ""),
        cwe_id=cwe_id,
        cwe_name=None,
        severity=_SEVERITY_MAP.get(vuln.get("Severity", "").upper(), FindingSeverity.info),
        message=vuln.get("Title") or vuln.get("Description", "")[:500],
        file_path=vuln.get("_target", ""),
        start_line=0,
        end_line=0,
        language=vuln.get("_ecosystem"),
        raw_output=vuln,
    )


def _first_cwe(cwe_list: list[str]) -> str | None:
    if not cwe_list:
        return None
    m = re.match(r"(CWE-\d+)", cwe_list[0])
    return m.group(1) if m else cwe_list[0]
