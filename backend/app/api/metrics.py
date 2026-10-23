"""RF-PAN-01 — the five absolute indicators + breakdown by analysis type.

For Phase B the ground-truth signals are limited: we have real `val01_compiles`
and `gate02_rule_cleared` from the pipeline, but no human verdicts yet (those
land in Inc 6 via CVEfixes). We compute the metrics we can from the DB and
leave CVEfixes-sourced indicators at None until Inc 6 wires them in."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session


def _utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _cycle_time_anchor(finding):
    """Return the "cycle time starts here" timestamp for a finding, using the
    best signal we have. Preference order: scan_run.received_at (set by the
    webhook) → scan_run.started_at (set when the Celery task picks up) →
    finding.created_at (last-resort for legacy data). Returns None if nothing
    is available (shouldn't happen in practice)."""
    sr = finding.scan_run if finding else None
    if sr is not None:
        if sr.received_at:
            return sr.received_at
        if sr.started_at:
            return sr.started_at
    return finding.created_at if finding else None

from app.api.auth import current_user
from app.core.database import get_db
from app.models.finding import Finding
from app.models.patch import Patch, PatchState
from app.models.user import User
from app.schemas.dashboard import KpiValue, MetricsBreakdownRow, MetricsResponse

router = APIRouter(prefix="/api/v1", tags=["metrics"])


@router.get("/metrics", response_model=MetricsResponse)
def get_metrics(
    repository_id: str | None = None,
    period: str = Query("12w", description="4w|12w|6mo"),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    patches_q = db.query(Patch).join(Finding, Patch.finding_id == Finding.id)
    if repository_id:
        patches_q = patches_q.filter(Finding.repository_id == repository_id)
    all_patches = patches_q.all()

    sample_size = len(all_patches)

    kpis = _compute_kpis(all_patches)
    breakdown = _compute_breakdown(all_patches)

    period_labels = {"4w": "4 semanas", "12w": "12 semanas", "6mo": "6 meses"}
    return MetricsResponse(
        period_label=period_labels.get(period, period),
        kpis=kpis,
        breakdown=breakdown,
        sample_size=sample_size,
        note=(
            "Verdaderos positivos y verdaderos negativos requieren veredicto humano "
            "(Inc 6, CVEfixes). Hasta entonces, los valores se derivan de los parches "
            "cuyo PR fue aceptado o descartado."
        ),
    )


def _compute_kpis(patches: list[Patch]) -> list[KpiValue]:
    total = len(patches)
    if total == 0:
        return _empty_kpis()

    syntactic_pass = sum(1 for p in patches if p.val01_compiles)
    rule_cleared = sum(1 for p in patches if p.gate02_rule_cleared)
    functional_pass = sum(
        1
        for p in patches
        if p.val01_compiles and p.gate02_rule_cleared and (p.val01_tests_pass is not False)
    )

    # Cycle time (thesis §3.4): webhook reception → PR published. We prefer
    # scan_run.received_at (set by the webhook before Celery pickup); fall back
    # to started_at for ScanRuns created before the received_at column existed,
    # and finally to finding.created_at for the oldest rows. This keeps the
    # metric monotonic across the migration without inventing data.
    times = []
    for p in patches:
        if not (p.published_at and p.finding):
            continue
        anchor = _cycle_time_anchor(p.finding)
        if anchor is None:
            continue
        times.append((_utc(p.published_at) - _utc(anchor)).total_seconds())
    times.sort()
    median_time = 0.0
    if times:
        mid = len(times) // 2
        median_time = times[mid] if len(times) % 2 else (times[mid - 1] + times[mid]) / 2

    return [
        KpiValue(
            key="true_positive_rate",
            label="Verdaderos positivos",
            value=round(100 * rule_cleared / total, 1) if total else 0.0,
            unit="percent",
        ),
        KpiValue(
            key="true_negative_rate",
            label="Verdaderos negativos",
            value=0.0,  # requires CVEfixes labelled data; left at 0 until Inc 6
            unit="percent",
        ),
        KpiValue(
            key="syntactic_valid",
            label="Parches sintácticamente válidos",
            value=round(100 * syntactic_pass / total, 1),
            unit="percent",
        ),
        KpiValue(
            key="functional_adequate",
            label="Parches funcionalmente adecuados",
            value=round(100 * functional_pass / total, 1),
            unit="percent",
        ),
        KpiValue(
            key="median_detection_to_pr",
            label="Detección → PR (mediana)",
            value=median_time,
            unit="seconds",
        ),
    ]


def _compute_breakdown(patches: list[Patch]) -> list[MetricsBreakdownRow]:
    buckets: dict[str, list[Patch]] = {"SAST": [], "SCA": []}
    for p in patches:
        if not p.finding:
            continue
        if p.finding.engine.value == "semgrep":
            buckets["SAST"].append(p)
        elif p.finding.engine.value == "trivy":
            buckets["SCA"].append(p)

    rows = []
    for engine, group in buckets.items():
        if not group:
            continue
        n = len(group)
        syntactic = sum(1 for p in group if p.val01_compiles) / n * 100
        tp = sum(1 for p in group if p.gate02_rule_cleared) / n * 100
        functional = (
            sum(
                1
                for p in group
                if p.val01_compiles
                and p.gate02_rule_cleared
                and (p.val01_tests_pass is not False)
            )
            / n
            * 100
        )
        times = []
        for p in group:
            if not (p.published_at and p.finding):
                continue
            anchor = _cycle_time_anchor(p.finding)
            if anchor is not None:
                times.append((_utc(p.published_at) - _utc(anchor)).total_seconds())
        times.sort()
        median_time = 0.0
        if times:
            mid = len(times) // 2
            median_time = times[mid] if len(times) % 2 else (times[mid - 1] + times[mid]) / 2
        rows.append(
            MetricsBreakdownRow(
                engine=engine,
                tp_pct=round(tp, 1),
                tn_pct=0.0,  # Inc 6
                syntactic_pct=round(syntactic, 1),
                functional_pct=round(functional, 1),
                median_time_seconds=median_time,
            )
        )
    return rows


def _empty_kpis() -> list[KpiValue]:
    return [
        KpiValue(key="true_positive_rate", label="Verdaderos positivos", value=0.0, unit="percent"),
        KpiValue(key="true_negative_rate", label="Verdaderos negativos", value=0.0, unit="percent"),
        KpiValue(key="syntactic_valid", label="Parches sintácticamente válidos", value=0.0, unit="percent"),
        KpiValue(key="functional_adequate", label="Parches funcionalmente adecuados", value=0.0, unit="percent"),
        KpiValue(key="median_detection_to_pr", label="Detección → PR (mediana)", value=0.0, unit="seconds"),
    ]


# Suppress unused-import warning while keeping the enum available for future state logic
_ = PatchState
