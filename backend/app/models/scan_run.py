from __future__ import annotations

from datetime import datetime
from enum import Enum

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid, utcnow


class ScanRunStatus(str, Enum):
    running = "running"
    completed = "completed"
    failed = "failed"


class ScanRun(Base, TimestampMixin):
    __tablename__ = "scan_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id"), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    branch: Mapped[str] = mapped_column(String(255), nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(50), default="manual")
    status: Mapped[ScanRunStatus] = mapped_column(
        SAEnum(ScanRunStatus, native_enum=False), default=ScanRunStatus.running
    )
    # Reception timestamp (webhook arrival). The thesis defines cycle time as
    # starting here — before clone/engines/LLM — not at `started_at`, which is
    # when the task begins actual work (after Celery pickup). nullable=True
    # covers ScanRuns created before this column existed; the metric helper
    # falls back to started_at for those.
    received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(nullable=True)

    repository: Mapped[Repository] = relationship(back_populates="scan_runs")
    findings: Mapped[list[Finding]] = relationship(back_populates="scan_run")


from app.models.finding import Finding  # noqa: E402
from app.models.repository import Repository  # noqa: E402
