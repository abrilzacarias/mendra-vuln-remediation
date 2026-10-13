from __future__ import annotations

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid


class Dependency(Base, TimestampMixin):
    """A software dependency surfaced by SCA (Trivy). One Dependency may have many Findings
    (one per CVE affecting it)."""

    __tablename__ = "dependencies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=False)
    manifest_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)

    findings: Mapped[list[Finding]] = relationship(back_populates="dependency")


from app.models.finding import Finding  # noqa: E402
