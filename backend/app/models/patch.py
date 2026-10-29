from __future__ import annotations

from enum import Enum

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum as SAEnum, Float, ForeignKey, JSON, String, Text, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid


class PatchState(str, Enum):
    """Patch lifecycle.

    - proposed: LLM returned a can_fix=true patch, awaiting VAL-01 + GATE-02 (Inc 4).
    - discarded: can_fix=false, LLM failure, context too large, or RF-GATE-01 rejected.
    - validated: gates passed and `auto_publish` was selected — the publisher
      task will open an MR shortly (transient; terminates in `published` or,
      on open-MR failure, falls back to `needs_review`).
    - needs_review: gates passed but RF-VAL-02 refers to a human
      (confidence below auto-publish threshold, tests failed, or auto-publish
      MR open failed). A reviewer either approves (→ validated → published) or
      discards (→ discarded) via `POST /api/v1/patches/{id}/{publish,discard}`.
    - published: PR opened on the repository (Inc 4).
    - merged: PR was merged in GitLab (reconciled via `merge_request` webhook
      with `action=merge`). Terminal success state for the "every fix is a
      reviewable PR" invariant.
    - rejected: validation failed (Inc 4).
    """

    proposed = "proposed"
    discarded = "discarded"
    validated = "validated"
    needs_review = "needs_review"
    published = "published"
    merged = "merged"
    # MR closed in GitLab without merging: a reviewer turned the fix down there.
    closed = "closed"
    rejected = "rejected"


class Patch(Base, TimestampMixin):
    """RF-LLM-01 output persisted. One Finding may have many Patches over time
    (e.g. re-scan with a different model); the latest proposed is the canonical one."""

    __tablename__ = "patches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False)

    can_fix: Mapped[bool] = mapped_column(nullable=False)
    cwe: Mapped[str] = mapped_column(String(50), default="")
    explanation: Mapped[str] = mapped_column(Text, default="")
    fixed_code: Mapped[str] = mapped_column(Text, default="")
    change_summary: Mapped[str] = mapped_column(String(500), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    residual_risk: Mapped[str] = mapped_column(Text, default="")

    state: Mapped[PatchState] = mapped_column(
        SAEnum(PatchState, native_enum=False), default=PatchState.proposed
    )
    llm_model: Mapped[str] = mapped_column(String(100), default="")

    # Range of the original file that fixed_code replaces (0, 0 = whole file)
    unit_start_line: Mapped[int] = mapped_column(default=0)
    unit_end_line: Mapped[int] = mapped_column(default=0)
    # Verbatim original text of the unit, snapshotted at scan time so the
    # dashboard can render a diff after the tmpdir is cleaned up.
    original_unit: Mapped[str | None] = mapped_column(Text, nullable=True)

    # VAL-01 results (null until validation runs; test fields null if no test is applicable)
    val01_compiles: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    val01_tests_pass: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    val01_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    # GATE-02 results
    gate02_rule_cleared: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    gate02_diff_in_scope: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    gate02_out_of_scope_paths: Mapped[list | None] = mapped_column(JSON, nullable=True)

    # Publication tracking
    published_mr_iid: Mapped[int | None] = mapped_column(nullable=True)
    # Mirrors the MR's GitLab Draft status so the dashboard can pick actions
    # without a GitLab round-trip per page load.
    mr_draft: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Ollama `prompt_eval_count` for the invocation that produced this Patch.
    # Lets Chapter VI answer "how saturated was the context window on failed
    # vs successful patches?". Null for pre-item-9 rows, SCA-bumper patches,
    # and other non-LLM paths (duplicate markers, abstentions from gate).
    prompt_tokens: Mapped[int | None] = mapped_column(nullable=True)

    # RF-GATE-01 — snapshot of the originating finding's fingerprint. Kept here
    # (not just via join to Finding) so the gate can detect duplicates without
    # loading the Finding of a different scan_run. Also lets a `superseded_by`
    # patch chain stay queryable after old scan_runs expire.
    finding_fingerprint: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    # When another scan rediscovers the same bug while this patch is still
    # active (needs_review / validated / published), the new attempt is NOT
    # sent to the LLM; instead a marker Patch is created pointing here so the
    # dashboard can group duplicates under the canonical patch.
    superseded_by_patch_id: Mapped[str | None] = mapped_column(
        ForeignKey("patches.id"), nullable=True
    )

    finding: Mapped[Finding] = relationship(back_populates="patches")


from app.models.finding import Finding  # noqa: E402
