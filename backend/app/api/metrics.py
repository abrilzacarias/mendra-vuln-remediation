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

    # Denominator fix: we previously divided by `len(patches)`, which counted
    # LLM abstentions and history-only skips (can_fix=False) as "failures".
    # That penalised the pipeline for findings it correctly refused to touch.
    # The honest denominator is "patches where a fix was proposed and
    # validation was attempted" — only those have a meaningful numerator.
    proposed = [p for p in patches if p.can_fix]
    proposed_total = len(proposed)

    # VAL-01 compile check now returns None when the toolchain is missing or the
    # language is unsupported — exclude those from both numerator and denominator
    # of `syntactic_valid` so a repo whose language we can't lint doesn't appear
    # as 100% valid. Must use `is True` / `is not None` (not truthy) because
    # `bool | None`: None is falsy but means "not verified", not "failed".
    syntactic_verified = [p for p in proposed if p.val01_compiles is not None]
    syntactic_denominator = len(syntactic_verified)
    syntactic_pass = sum(1 for p in syntactic_verified if p.val01_compiles)
    rule_cleared = sum(1 for p in proposed if p.gate02_rule_cleared)
    # Functional stays scoped to patches where compile ran: a None in val01_compiles
    # means we don't know whether the LLM output even parses — not a basis for
    # calling it "functionally adequate".
    functional_pass = sum(
        1
        for p in syntactic_verified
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

    def _pct(num: int, den: int) -> float | None:
        return round(100 * num / den, 1) if den else None

    return [
        # Renamed from true_positive_rate: this is NOT precision in the
        # information-retrieval sense (we have no human verdicts yet). It is
        # a proxy: "did the originating engine stop firing on the patched
        # code?". True positives / negatives require labelled data from
        # CVEfixes (Inc 6) and will be surfaced then.
        KpiValue(
            key="rule_cleared_proxy_rate",
            label="Regla de origen resuelta (proxy)",
            value=_pct(rule_cleared, proposed_total),
            unit="percent",
            numerator=rule_cleared,
            denominator=proposed_total,
            note=(
                "Proporción de parches propuestos donde la regla que originó "
                "el hallazgo deja de disparar sobre el código parchado. Es un "
                "proxy — no un true-positive rate en sentido estricto. Requiere "
                "veredicto humano (Inc 6, CVEfixes) para transformarse en "
                "precisión real."
            ),
        ),
        # Explicitly marked as "no data yet" rather than 0 — rendering 0% for
        # a metric we literally cannot compute would be misleading.
        KpiValue(
            key="true_negative_rate",
            label="Verdaderos negativos (requiere Inc 6)",
            value=None,
            unit="percent",
            note=(
                "Requiere un conjunto etiquetado con código seguro (CVEfixes). "
                "Se poblará cuando Inc 6 agregue el evaluador."
            ),
        ),
        KpiValue(
            key="syntactic_valid",
            label="Parches sintácticamente válidos",
            value=_pct(syntactic_pass, syntactic_denominator),
            unit="percent",
            numerator=syntactic_pass,
            denominator=syntactic_denominator,
            note=(
                "Denominador: parches donde VAL-01 pudo correr (excluye "
                "abstenciones y parches en lenguajes sin validador disponible)."
            ),
        ),
        KpiValue(
            key="functional_adequate",
            label="Parches funcionalmente adecuados",
            value=_pct(functional_pass, syntactic_denominator),
            unit="percent",
            numerator=functional_pass,
            denominator=syntactic_denominator,
            note=(
                "Compilan, la regla de origen deja de disparar y, cuando hay "
                "pruebas asociadas, no fallan. Denominador: parches con VAL-01 ejecutado."
            ),
        ),
        KpiValue(
            key="median_detection_to_pr",
            # Renamed from "Detección → PR" to reflect what we actually
            # measure after item 3: desde la recepción del webhook (no desde
            # finding.created_at) hasta patch.published_at.
            label="Recepción → PR (mediana)",
            value=median_time if times else None,
            unit="seconds",
            numerator=len(times),
            denominator=None,
            note=(
                "Mediana desde que el webhook arriba (scan_run.received_at) "
                "hasta patch.published_at. Fallback a scan_run.started_at o "
                "finding.created_at para filas previas a la migración."
            ),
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
        # Same denominator policy as _compute_kpis: exclude abstentions so
        # rates reflect the LLM's actual output, not noise from skips.
        proposed = [p for p in group if p.can_fix]
        n = len(proposed)
        if n == 0:
            continue
        # Same policy as _compute_kpis: exclude patches where VAL-01 did not run
        # from `syntactic` / `functional` so unsupported-language rows don't skew
        # the per-engine bar chart.
        syntactic_verified = [p for p in proposed if p.val01_compiles is not None]
        sv_n = len(syntactic_verified)
        syntactic = (
            (sum(1 for p in syntactic_verified if p.val01_compiles) / sv_n * 100)
            if sv_n else 0.0
        )
        proxy = sum(1 for p in proposed if p.gate02_rule_cleared) / n * 100
        functional = (
            (
                sum(
                    1
                    for p in syntactic_verified
                    if p.val01_compiles
                    and p.gate02_rule_cleared
                    and (p.val01_tests_pass is not False)
                )
                / sv_n
                * 100
            )
            if sv_n else 0.0
        )
        times = []
        for p in proposed:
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
                rule_cleared_proxy_pct=round(proxy, 1),
                tn_pct=None,  # requires CVEfixes (Inc 6)
                syntactic_pct=round(syntactic, 1),
                functional_pct=round(functional, 1),
                median_time_seconds=median_time,
                sample_size=n,
            )
        )
    return rows


def _empty_kpis() -> list[KpiValue]:
    """Returned when there are zero patches at all. Values are None to
    preserve the "no data" vs "0%" distinction."""
    def _empty(key: str, label: str, unit: str = "percent") -> KpiValue:
        return KpiValue(
            key=key, label=label, value=None, unit=unit,
            numerator=0, denominator=0,
            note="Sin parches propuestos todavía.",
        )
    return [
        _empty("rule_cleared_proxy_rate", "Regla de origen resuelta (proxy)"),
        _empty("true_negative_rate", "Verdaderos negativos (requiere Inc 6)"),
        _empty("syntactic_valid", "Parches sintácticamente válidos"),
        _empty("functional_adequate", "Parches funcionalmente adecuados"),
        _empty("median_detection_to_pr", "Recepción → PR (mediana)", unit="seconds"),
    ]


# Suppress unused-import warning while keeping the enum available for future state logic
_ = PatchState
