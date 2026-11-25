from __future__ import annotations

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, EncryptedString, TimestampMixin, new_uuid


class Repository(Base, TimestampMixin):
    __tablename__ = "repositories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False, unique=True)
    gitlab_project_id: Mapped[int | None] = mapped_column(nullable=True)
    # RF-SEC-01: encrypted at rest via Fernet (same mechanism as User.gitlab_access_token).
    # Widened to 1024 to fit the Fernet envelope (~1.4x base64 of a 32-byte token).
    webhook_secret: Mapped[str | None] = mapped_column(EncryptedString(1024), nullable=True)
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
    # RF-GATE-01 engine-confidence floor. Semgrep tags each finding LOW/MEDIUM/HIGH
    # confidence; findings below this floor are dropped before the LLM as noise.
    # Default MEDIUM preserves the original "drop LOW" behaviour; set LOW to keep
    # everything (nothing dropped), HIGH to also drop MEDIUM. Trivy/Gitleaks carry
    # no confidence field and are never dropped by this filter.
    min_engine_confidence: Mapped[str] = mapped_column(
        String(10), default="MEDIUM", server_default="MEDIUM", nullable=False
    )
    # Per-repo override for RF-VAL-02 auto-publish threshold. NULL = fall back
    # to decision.DEFAULT_AUTO_CONFIDENCE (0.85). Separating "not set" from
    # "explicitly chose a value" keeps the canonical default in one place
    # instead of being shadowed by the model default.
    confidence_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    output_language: Mapped[str] = mapped_column(String(50), default="english")
    # Chapter VI ablation variable: number of worked examples prepended to
    # the user prompt. 0 = baseline, higher = more guidance for the model.
    # Default 1 is the ablation winner from the Inc 6 sweep; the per-repo
    # column lets a cautious operator pin a higher value for critical repos.
    few_shot_count: Mapped[int] = mapped_column(Integer, default=1)
    # Chapter VI ablation variable: override the global `settings.llm_model`
    # for this specific repo. NULL = use the global default (production
    # policy). Non-null = a repo-level choice (e.g. "my repo is critical, use
    # the 14b model for better precision"). Validated against models actually
    # pulled on the Ollama host at inference time; invalid values fall back
    # to the global default with a warning.
    model_override: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # Per-repo sampling overrides. NULL = use the deployment default
    # (settings.llm_temperature / llm_top_p, the reproducible eval-v1 values).
    # A non-null value trades same-finding→same-patch reproducibility for the
    # operator's chosen sampling on THIS repo only — surfaced with a warning in
    # the panel. See docs/configurable-inference-params.md.
    llm_temperature: Mapped[float | None] = mapped_column(Float, nullable=True)
    llm_top_p: Mapped[float | None] = mapped_column(Float, nullable=True)
    # RF-LLM-01 second context source (app/remediation/project_context.py).
    # Off by default so existing repos keep the eval-v1 prompt; the budget
    # caps the whole block in Qwen tokens.
    project_context: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    project_context_budget: Mapped[int] = mapped_column(Integer, default=1024, nullable=False)
    exclusion_paths: Mapped[list] = mapped_column(JSON, default=list)
    excluded_rules: Mapped[list] = mapped_column(JSON, default=list)
    # Engine and trigger toggles surfaced in the Settings UI. Default True so
    # existing repos keep the pre-settings behavior (all engines, all triggers).
    scan_sast_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scan_sca_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scan_on_push: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scan_on_pr: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    repository: Mapped[Repository] = relationship(back_populates="configuration")


from app.models.scan_run import ScanRun  # noqa: E402 — avoids circular import at class level
from app.models.user import User  # noqa: E402
