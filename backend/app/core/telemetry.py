from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.event_log import EventLog
from app.models.patch import Patch, PatchState


def log_event(
    session: Session,
    entity_type: str,
    entity_id: str,
    event_type: str,
    payload: dict[str, Any] | None = None,
) -> EventLog:
    """Append a timestamped telemetry event to the session (not yet flushed)."""
    event = EventLog(
        entity_type=entity_type,
        entity_id=entity_id,
        event_type=event_type,
        payload=payload or {},
        created_at=datetime.now(timezone.utc),
    )
    session.add(event)
    return event


def latest_payload(session: Session, entity_type: str, entity_id: str, event_type: str) -> dict[str, Any]:
    event = (
        session.query(EventLog)
        .filter_by(entity_type=entity_type, entity_id=entity_id, event_type=event_type)
        .order_by(EventLog.created_at.desc())
        .first()
    )
    return event.payload if event else {}


def discard_reason(session: Session, p: Patch) -> str | None:
    """Why a patch was not published, or None if it was not discarded. Gate and
    confidence discards (`rejected`) keep their reason in the decision event;
    pre-gate discards (abstention, context, duplicate) in residual_risk."""
    if p.state == PatchState.rejected:
        reasons = latest_payload(session, "patch", p.id, "decision_resolved").get("reasons") or []
        return "; ".join(reasons) or "rejected by RF-VAL-02"
    if p.state == PatchState.discarded:
        return p.residual_risk or "discarded"
    return None
