"""RF-GATE-01 — pre-LLM filtering.

Reduces noise before the finding reaches the model. Four filters, applied in order:
  1. severity threshold (per-repo Configuration)
  2. engine confidence (per-repo floor; Semgrep uses metadata.confidence)
  3. exclusion lists (paths and rule IDs from Configuration)
  4. cross-engine deduplication (same file + line + CWE from different engines → keep one)

A dropped finding never gets a patch, so `partition_findings` also returns the
reason each dropped finding was skipped — persisted on the finding so the UI can
explain a bare "No patch" instead of leaving the reviewer guessing.
"""

from __future__ import annotations

from collections.abc import Iterable

import structlog

from app.models.finding import Finding, FindingSeverity
from app.models.repository import Configuration

log = structlog.get_logger()

# Skip-reason codes. Stable strings — persisted on Finding.remediation_skip_reason
# and mapped to human labels in the frontend.
SKIP_SEVERITY = "below_severity_threshold"
SKIP_CONFIDENCE = "low_confidence"
SKIP_EXCLUDED_PATH = "excluded_path"
SKIP_EXCLUDED_RULE = "excluded_rule"
SKIP_DUPLICATE = "duplicate_location"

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

_CONFIDENCE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def partition_findings(
    findings: Iterable[Finding], config: Configuration | None
) -> tuple[list[Finding], dict[str, str]]:
    """Apply RF-GATE-01 filters. Returns (kept, {finding_id: skip_reason})."""
    findings_list = list(findings)
    skipped: dict[str, str] = {}
    log.info("gate.start", input_count=len(findings_list))

    kept = findings_list
    kept = _by_severity(kept, config, skipped)
    kept = _by_engine_confidence(kept, config, skipped)
    kept = _by_exclusion_lists(kept, config, skipped)
    kept = _deduplicate_cross_engine(kept, skipped)

    log.info("gate.done", input_count=len(findings_list),
             kept_count=len(kept), skipped_count=len(skipped))
    return kept, skipped


def filter_findings(findings: Iterable[Finding], config: Configuration | None) -> list[Finding]:
    """Backward-compatible helper: the kept subset only."""
    return partition_findings(findings, config)[0]


# ── individual filters ───────────────────────────────────────────────────────


def _by_severity(
    findings: list[Finding], config: Configuration | None, skipped: dict[str, str]
) -> list[Finding]:
    threshold_str = (config.severity_threshold if config else "MEDIUM").upper()
    threshold = _SEVERITY_FROM_STRING.get(threshold_str, FindingSeverity.medium)
    min_rank = _SEVERITY_RANK[threshold]
    kept = []
    for f in findings:
        if _SEVERITY_RANK[f.severity] >= min_rank:
            kept.append(f)
        else:
            skipped[f.id] = SKIP_SEVERITY
    return kept


def _by_engine_confidence(
    findings: list[Finding], config: Configuration | None, skipped: dict[str, str]
) -> list[Finding]:
    """Drop Semgrep findings whose metadata confidence is below the per-repo floor.
    Trivy and Gitleaks don't carry a confidence field; keep all of theirs. A
    Semgrep finding with no confidence metadata is kept (no basis to drop it)."""
    floor = (config.min_engine_confidence if config and config.min_engine_confidence else "MEDIUM").upper()
    min_rank = _CONFIDENCE_RANK.get(floor, 2)
    kept = []
    for f in findings:
        if f.engine.value != "semgrep":
            kept.append(f)
            continue
        meta = (f.raw_output or {}).get("extra", {}).get("metadata", {})
        conf = str(meta.get("confidence", "")).upper()
        if conf and _CONFIDENCE_RANK.get(conf, 99) < min_rank:
            skipped[f.id] = SKIP_CONFIDENCE
            continue
        kept.append(f)
    return kept


def _by_exclusion_lists(
    findings: list[Finding], config: Configuration | None, skipped: dict[str, str]
) -> list[Finding]:
    if not config:
        return findings
    excluded_paths: list[str] = config.exclusion_paths or []
    excluded_rules: list[str] = config.excluded_rules or []
    kept = []
    for f in findings:
        if f.rule_id in excluded_rules:
            skipped[f.id] = SKIP_EXCLUDED_RULE
            continue
        if any(f.file_path.startswith(p) for p in excluded_paths):
            skipped[f.id] = SKIP_EXCLUDED_PATH
            continue
        kept.append(f)
    return kept


def _deduplicate_cross_engine(
    findings: list[Finding], skipped: dict[str, str]
) -> list[Finding]:
    """When two engines report the same (file, start_line, cwe), keep the highest severity."""
    bucket: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.file_path, f.start_line, f.cwe_id or f.rule_id)
        current = bucket.get(key)
        if current is None:
            bucket[key] = f
        elif _SEVERITY_RANK[f.severity] > _SEVERITY_RANK[current.severity]:
            skipped[current.id] = SKIP_DUPLICATE
            bucket[key] = f
        else:
            skipped[f.id] = SKIP_DUPLICATE
    return list(bucket.values())
