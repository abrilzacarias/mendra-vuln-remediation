from __future__ import annotations

from enum import Enum

from sqlalchemy import JSON, Boolean, Enum as SAEnum, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid


class FindingEngine(str, Enum):
    semgrep = "semgrep"
    trivy = "trivy"
    gitleaks = "gitleaks"


class FindingSeverity(str, Enum):
    critical = "CRITICAL"
    high = "HIGH"
    medium = "MEDIUM"
    low = "LOW"
    info = "INFO"


class FindingState(str, Enum):
    pending = "pending"
    discarded = "discarded"
    referred_to_review = "referred_to_review"
    published = "published"
    resolved = "resolved"
    # Reviewer verdict, applied to every finding sharing the fingerprint so
    # later scans of the same code are suppressed by RF-GATE-01.
    false_positive = "false_positive"
    # Same fingerprint as a finding whose patch is still in flight (RF-GATE-01).
    duplicate = "duplicate"


class Finding(Base, TimestampMixin):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[str] = mapped_column(ForeignKey("scan_runs.id"), nullable=False)
    repository_id: Mapped[str] = mapped_column(ForeignKey("repositories.id"), nullable=False)
    engine: Mapped[FindingEngine] = mapped_column(
        SAEnum(FindingEngine, native_enum=False), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(50), nullable=True)
    cwe_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[FindingSeverity] = mapped_column(
        SAEnum(FindingSeverity, native_enum=False), nullable=False
    )
    message: Mapped[str] = mapped_column(nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    language: Mapped[str | None] = mapped_column(String(50), nullable=True)
    state: Mapped[FindingState] = mapped_column(
        SAEnum(FindingState, native_enum=False), default=FindingState.pending
    )
    raw_output: Mapped[dict] = mapped_column(JSON, nullable=False)

    # RF-GATE-01: stable 16-char SHA-256 for this specific bug. Resistant to
    # line-number shifts (uses enclosing symbol, not line) so a refactor that
    # moves a vulnerable function around doesn't re-trigger the LLM. Computed
    # by app/engines/fingerprint.py at parse_finding time. nullable=True covers
    # findings persisted before the column existed; the gate checks IS NOT NULL
    # before honoring it.
    fingerprint: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)

    # RF-GATE-01: why the pre-LLM gate skipped this finding, so the UI can
    # explain a bare "No patch" (low_confidence, below_severity_threshold,
    # excluded_path, excluded_rule, duplicate_location). NULL = reached the LLM.
    remediation_skip_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)

    # Gitleaks only: True when the secret was reported from git history but is
    # already gone from the working tree. These are NOT patchable (there is no
    # code to rewrite) — the credential simply needs to be rotated upstream.
    # The orchestrator skips the LLM for these and marks them accordingly.
    history_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False
    )

    # SCA-only link; null for Semgrep and Gitleaks findings
    dependency_id: Mapped[str | None] = mapped_column(
        ForeignKey("dependencies.id"), nullable=True
    )

    scan_run: Mapped[ScanRun] = relationship(back_populates="findings")
    dependency: Mapped[Dependency | None] = relationship(back_populates="findings")
    patches: Mapped[list[Patch]] = relationship(back_populates="finding")


from app.models.dependency import Dependency  # noqa: E402
from app.models.patch import Patch  # noqa: E402
from app.models.scan_run import ScanRun  # noqa: E402
