from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.event_log import EventLog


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
