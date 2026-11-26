"""Per-repo Configuration + system runtime info surfaced on the Settings page.

Configuration persists in the `configurations` table (one row per repo) and
feeds RF-GATE-01 (exclusion paths), the webhook handler (push/PR triggers), and
the scan task (SAST/SCA engine toggles). System runtime values are surfaced
READ-ONLY here (transparency, not editable from the panel): they are deployment
config set via env, defaulting to the eval-v1 validated values (temperature 0,
the canonical model). An operator changes them in `.env`, not in the UI."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.core.config import settings as app_settings
from app.core.database import get_db
from app.core.gitlab_access import CONFIGURE_LEVEL, REVIEW_LEVEL, assert_repo_access
from app.core.telemetry import log_event
from app.models.repository import Configuration, Repository
from app.models.user import User
from app.remediation.decision import DEFAULT_AUTO_CONFIDENCE

router = APIRouter(prefix="/api/v1", tags=["settings"])


# ── schemas ──────────────────────────────────────────────────────────────────


class ConfigurationResponse(BaseModel):
    repository_id: str
    scan_sast_enabled: bool
    scan_sca_enabled: bool
    scan_on_push: bool
    scan_on_pr: bool
    severity_threshold: str
    min_engine_confidence: str
    exclusion_paths: list[str]
    excluded_rules: list[str]
    output_language: str
    confidence_threshold: float | None
    project_context: bool
    project_context_budget: int
    # RF-CFG-01: NULL = this repo uses the deployment default (settings.llm_*).
    llm_temperature: float | None = None
    llm_top_p: float | None = None


class ConfigurationUpdate(BaseModel):
    scan_sast_enabled: bool | None = None
    scan_sca_enabled: bool | None = None
    scan_on_push: bool | None = None
    scan_on_pr: bool | None = None
    severity_threshold: str | None = Field(default=None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    min_engine_confidence: str | None = Field(default=None, pattern="^(LOW|MEDIUM|HIGH)$")
    exclusion_paths: list[str] | None = None
    excluded_rules: list[str] | None = None
    output_language: str | None = None
    # RF-CFG-01: per-repo override for the auto-publish confidence threshold.
    # NULL = fall back to decision.DEFAULT_AUTO_CONFIDENCE (0.85).
    confidence_threshold: float | None = None
    project_context: bool | None = None
    # Upper bound keeps the block well inside the 8192 window next to the
    # system prompt, few-shot and target unit.
    project_context_budget: int | None = Field(default=None, ge=0, le=4096)
    # Per-repo sampling override; send null to clear it (back to the default).
    llm_temperature: float | None = Field(default=None, ge=0, le=2)
    llm_top_p: float | None = Field(default=None, ge=0, le=1)


class SystemRuntimeResponse(BaseModel):
    """Runtime values fixed by the thesis — surfaced for transparency, not editable."""
    llm_endpoint: str
    llm_model: str
    llm_temperature: float
    llm_top_p: float
    llm_num_ctx: int
    llm_seed: int
    auto_publish_threshold: float
    gitlab_url: str


# ── helpers ──────────────────────────────────────────────────────────────────


def _get_or_create_config(repo: Repository, db: Session) -> Configuration:
    if repo.configuration is not None:
        return repo.configuration
    config = Configuration(repository_id=repo.id)
    db.add(config)
    db.commit()
    db.refresh(config)
    return config


def _to_response(c: Configuration) -> ConfigurationResponse:
    return ConfigurationResponse(
        repository_id=c.repository_id,
        scan_sast_enabled=c.scan_sast_enabled,
        scan_sca_enabled=c.scan_sca_enabled,
        scan_on_push=c.scan_on_push,
        scan_on_pr=c.scan_on_pr,
        severity_threshold=c.severity_threshold,
        min_engine_confidence=c.min_engine_confidence,
        exclusion_paths=list(c.exclusion_paths or []),
        excluded_rules=list(c.excluded_rules or []),
        output_language=c.output_language,
        confidence_threshold=c.confidence_threshold,
        project_context=c.project_context,
        project_context_budget=c.project_context_budget,
        llm_temperature=c.llm_temperature,
        llm_top_p=c.llm_top_p,
    )


# ── endpoints ────────────────────────────────────────────────────────────────


@router.get(
    "/repositories/{repository_id}/configuration",
    response_model=ConfigurationResponse,
)
def get_configuration(
    repository_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    repo = db.get(Repository, repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    assert_repo_access(user, repo, db, REVIEW_LEVEL)
    config = _get_or_create_config(repo, db)
    return _to_response(config)


@router.put(
    "/repositories/{repository_id}/configuration",
    response_model=ConfigurationResponse,
)
def update_configuration(
    repository_id: str,
    body: ConfigurationUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    repo = db.get(Repository, repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    assert_repo_access(user, repo, db, CONFIGURE_LEVEL)
    config = _get_or_create_config(repo, db)

    changes: dict[str, object] = {}
    for field, value in body.model_dump(exclude_unset=True).items():
        current = getattr(config, field)
        if current != value:
            setattr(config, field, value)
            changes[field] = value

    if changes:
        log_event(db, "configuration", config.id, "configuration_updated", {
            "actor_user_id": user.id,
            "actor_username": user.username,
            "changes": changes,
        })
        db.commit()
        db.refresh(config)

    return _to_response(config)


@router.get("/system/runtime", response_model=SystemRuntimeResponse)
def get_system_runtime(_: User = Depends(current_user)):
    """Read-only runtime values, surfaced so operators can verify what the model
    actually ran with. These are deployment config (env); the defaults are the
    eval-v1 validated values (temperature 0 for reproducibility)."""
    return SystemRuntimeResponse(
        llm_endpoint=app_settings.ollama_url,
        llm_model=app_settings.llm_model,
        llm_temperature=app_settings.llm_temperature,
        llm_top_p=app_settings.llm_top_p,
        llm_num_ctx=app_settings.llm_num_ctx,
        llm_seed=app_settings.llm_seed,
        auto_publish_threshold=DEFAULT_AUTO_CONFIDENCE,
        gitlab_url=app_settings.gitlab_public_url,
    )
