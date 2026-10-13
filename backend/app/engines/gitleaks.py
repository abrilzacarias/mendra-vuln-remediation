import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings
from app.models.finding import Finding, FindingEngine, FindingSeverity

log = structlog.get_logger()


def run_gitleaks(repo_path: str | Path) -> list[dict[str, Any]]:
    """RF-SEC-01: scan current code and git history for secrets."""
    repo_path = Path(repo_path)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as out:
        report_path = out.name

    cmd = [
        "gitleaks",
        "detect",
        "--source", str(repo_path),
        "--report-format", "json",
        "--report-path", report_path,
        "--no-banner",
        "--exit-code", "0",  # we parse the report ourselves; non-zero exit = found secrets
    ]

    log.info("gitleaks.start", path=str(repo_path))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.gitleaks_timeout_seconds,
        )
        if result.returncode not in (0, 1):
            log.error("gitleaks.error", returncode=result.returncode, stderr=result.stderr[:500])
            raise RuntimeError(f"Gitleaks exited {result.returncode}: {result.stderr[:200]}")

        with open(report_path) as f:
            data = json.load(f) if Path(report_path).stat().st_size > 0 else []

        log.info("gitleaks.done", secret_count=len(data))
        return data
    finally:
        Path(report_path).unlink(missing_ok=True)


def parse_finding(raw: dict[str, Any], scan_run_id: str, repository_id: str) -> Finding:
    # Mask the secret before persisting — never store the actual credential
    masked = _mask(raw.get("Secret") or raw.get("Match") or "")
    sanitized = {**raw, "Secret": masked, "Match": masked}

    return Finding(
        scan_run_id=scan_run_id,
        repository_id=repository_id,
        engine=FindingEngine.gitleaks,
        rule_id=raw.get("RuleID", ""),
        cwe_id="CWE-798",  # Use of Hard-coded Credentials
        cwe_name="Use of Hard-coded Credentials",
        severity=FindingSeverity.high,  # all exposed secrets are high by default
        message=raw.get("Description") or f"Secret detected: {raw.get('RuleID', '')}",
        file_path=raw.get("File", ""),
        start_line=raw.get("StartLine", 0),
        end_line=raw.get("EndLine", 0),
        language=None,
        raw_output=sanitized,
    )


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"
