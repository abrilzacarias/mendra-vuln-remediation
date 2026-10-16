"""RF-GATE-01 — pre-LLM filtering.

Reduces noise before the finding reaches the model. Four filters, applied in order:
  1. severity threshold (per-repo Configuration)
  2. engine confidence (minimum from the raw engine output; Semgrep uses metadata.confidence)
  3. exclusion lists (paths and rule IDs from Configuration)
  4. cross-engine deduplication (same file + line + CWE from different engines → keep one)
"""

from __future__ import annotations

from collections.abc import Iterable

import structlog

from app.models.finding import Finding, FindingSeverity
from app.models.repository import Configuration

log = structlog.get_logger()

_SEVERITY_RANK = {
    FindingSeverity.critical: 4,
    FindingSeverity.high: 3,
    FindingSeverity.medium: 2,
    FindingSeverity.low: 1,
    FindingSeverity.info: 0,
}

_SEVERITY_FROM_STRING = {
    "CRITICAL": FindingSeverity.critical,
    "HIGH": FindingSeverity.high,
    "MEDIUM": FindingSeverity.medium,
    "LOW": FindingSeverity.low,
    "INFO": FindingSeverity.info,
}


def filter_findings(findings: Iterable[Finding], config: Configuration | None) -> list[Finding]:
    """Apply RF-GATE-01 filters and return the subset that should go to the LLM."""
    findings_list = list(findings)
    log.info("gate.start", input_count=len(findings_list))

    kept = findings_list
    kept = _by_severity(kept, config)
    kept = _by_engine_confidence(kept)
    kept = _by_exclusion_lists(kept, config)
    kept = _deduplicate_cross_engine(kept)

    log.info("gate.done", input_count=len(findings_list), kept_count=len(kept))
    return kept


# ── individual filters ───────────────────────────────────────────────────────


def _by_severity(findings: list[Finding], config: Configuration | None) -> list[Finding]:
    threshold_str = (config.severity_threshold if config else "MEDIUM").upper()
    threshold = _SEVERITY_FROM_STRING.get(threshold_str, FindingSeverity.medium)
    min_rank = _SEVERITY_RANK[threshold]
    return [f for f in findings if _SEVERITY_RANK[f.severity] >= min_rank]


def _by_engine_confidence(findings: list[Finding]) -> list[Finding]:
    """Drop Semgrep findings explicitly marked as LOW confidence by their metadata.
    Trivy and Gitleaks don't carry a confidence field; keep all of theirs."""
    kept = []
    for f in findings:
        if f.engine.value != "semgrep":
            kept.append(f)
            continue
        meta = (f.raw_output or {}).get("extra", {}).get("metadata", {})
        conf = str(meta.get("confidence", "")).upper()
        if conf != "LOW":
            kept.append(f)
    return kept


def _by_exclusion_lists(findings: list[Finding], config: Configuration | None) -> list[Finding]:
    if not config:
        return findings
    excluded_paths: list[str] = config.exclusion_paths or []
    excluded_rules: list[str] = config.excluded_rules or []
    kept = []
    for f in findings:
        if f.rule_id in excluded_rules:
            continue
        if any(f.file_path.startswith(p) for p in excluded_paths):
            continue
        kept.append(f)
    return kept


def _deduplicate_cross_engine(findings: list[Finding]) -> list[Finding]:
    """When two engines report the same (file, start_line, cwe), keep the highest severity."""
    bucket: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.file_path, f.start_line, f.cwe_id or f.rule_id)
        current = bucket.get(key)
        if current is None or _SEVERITY_RANK[f.severity] > _SEVERITY_RANK[current.severity]:
            bucket[key] = f
    return list(bucket.values())
