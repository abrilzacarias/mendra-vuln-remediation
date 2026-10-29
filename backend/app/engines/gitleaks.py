import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings
from app.models.finding import Finding, FindingEngine, FindingSeverity

log = structlog.get_logger()


def run_gitleaks(repo_path: str | Path, scan_tree_only: bool = False) -> list[dict[str, Any]]:
    """RF-SEC-01: scan for secrets.

    scan_tree_only=False (default): include git history. Used by the initial
    scan to catch secrets that may already be leaked in past commits.

    scan_tree_only=True: scan ONLY the current filesystem (passes `--no-git`
    to gitleaks). This is what GATE-02 needs: after a patch, we ask "does the
    rule still fire on the patched working tree?". If we leave git history in,
    a secret that lived in a prior commit will keep firing even though the
    patched file no longer contains it — the patch would be unfairly discarded.
    """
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
    if scan_tree_only:
        cmd.append("--no-git")

    log.info("gitleaks.start", path=str(repo_path), scan_tree_only=scan_tree_only)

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


def classify_history_only(repo_path: str | Path) -> list[dict[str, Any]]:
    """Scan twice (with and without git history) and tag each finding with
    `history_only` so the orchestrator can route it correctly.

    - Findings reported by both passes still live in the current working tree
      and are REMEDIABLE: `history_only=False` → the LLM is invited to fix them.
    - Findings reported only by the history pass are LEAKED-BUT-ALREADY-GONE:
      `history_only=True` → the orchestrator must skip the LLM (there is nothing
      to patch in the current code) and surface the finding as "rotate the
      credential"; the literal remains in commit history forever.

    Matching key: Gitleaks' `Fingerprint` (stable `file:rule:startline:secret`),
    with a `(File, RuleID, Match)` fallback for older report versions.
    """
    repo_path = Path(repo_path)
    full = run_gitleaks(repo_path, scan_tree_only=False)
    tree = run_gitleaks(repo_path, scan_tree_only=True)
    # Gitleaks reports relative paths when scanning git history ("config.py")
    # and absolute paths with --no-git ("/tmp/.../config.py"). Normalize both
    # sides to a path relative to `repo_path` so the fingerprint matches.
    tree_keys = {_fingerprint(_normalize_file(r, repo_path)) for r in tree}
    classified: list[dict[str, Any]] = []
    history_only_count = 0
    for r in full:
        is_history_only = _fingerprint(_normalize_file(r, repo_path)) not in tree_keys
        if is_history_only:
            history_only_count += 1
        classified.append({**r, "history_only": is_history_only})
    log.info(
        "gitleaks.classified",
        total=len(full),
        current=len(full) - history_only_count,
        history_only=history_only_count,
    )
    return classified


def _normalize_file(raw: dict[str, Any], repo_path: Path) -> dict[str, Any]:
    """Return a shallow copy of `raw` with File rewritten relative to `repo_path`
    so fingerprints match between the history pass (relative paths) and the
    --no-git pass (absolute paths)."""
    f = raw.get("File", "")
    try:
        rel = str(Path(f).resolve().relative_to(repo_path.resolve()))
    except (ValueError, OSError):
        rel = f  # already relative, or outside repo_path — leave as-is
    return {**raw, "File": rel}


def _fingerprint(raw: dict[str, Any]) -> str:
    """Stable identity for a Gitleaks finding across the two scan passes.

    We intentionally do NOT use Gitleaks' native `Fingerprint` field here: it
    includes the commit SHA when scanning history and omits it with --no-git,
    so the two passes produce different fingerprints for the same literal.
    Our hand-rolled key is (File, RuleID, Match-of-secret), which is stable
    across passes and uniquely identifies the leak within a working tree."""
    return f"{raw.get('File', '')}|{raw.get('RuleID', '')}|{raw.get('Match', '')}"


def parse_finding(raw: dict[str, Any], scan_run_id: str, repository_id: str) -> Finding:
    from app.engines.fingerprint import gitleaks_fingerprint
    from app.engines.semgrep import _language_from_path

    # Compute the fingerprint BEFORE masking: the match literal is the stable
    # identity of this specific leak and we want it hashed, not the asterisks.
    fp = gitleaks_fingerprint(raw)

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
        # VAL-01 and the GATE-02 stdlib-import exception both key on language;
        # without it a secret fix that adds `import os` is discarded.
        language=_language_from_path(raw.get("File", "")),
        history_only=bool(raw.get("history_only", False)),
        raw_output=sanitized,
        fingerprint=fp,
    )


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"
