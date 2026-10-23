from __future__ import annotations

from sqlalchemy import JSON, Boolean, Float, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid


class Repository(Base, TimestampMixin):
    __tablename__ = "repositories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False, unique=True)
    gitlab_project_id: Mapped[int | None] = mapped_column(nullable=True)
    webhook_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)

    scan_runs: Mapped[list[ScanRun]] = relationship(back_populates="repository")
    configuration: Mapped[Configuration | None] = relationship(
        back_populates="repository", uselist=False, cascade="all, delete-orphan"
    )
    users: Mapped[list[User]] = relationship(
        secondary="user_repositories", back_populates="repositories"
    )


class Configuration(Base, TimestampMixin):
    __tablename__ = "configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("repositories.id"), nullable=False, unique=True
    )
    severity_threshold: Mapped[str] = mapped_column(String(20), default="MEDIUM")
    # Per-repo override for RF-VAL-02 auto-publish threshold. NULL = fall back
    # to decision.DEFAULT_AUTO_CONFIDENCE (0.85). Separating "not set" from
    # "explicitly chose a value" keeps the canonical default in one place
    # instead of being shadowed by the model default.
    confidence_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    output_language: Mapped[str] = mapped_column(String(50), default="english")
    exclusion_paths: Mapped[list] = mapped_column(JSON, default=list)
    excluded_rules: Mapped[list] = mapped_column(JSON, default=list)

    repository: Mapped[Repository] = relationship(back_populates="configuration")


from app.models.scan_run import ScanRun  # noqa: E402 — avoids circular import at class level
from app.models.user import User  # noqa: E402
