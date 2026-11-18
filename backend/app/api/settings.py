"""Per-repo Configuration + system runtime info surfaced on the Settings page.

Configuration persists in the `configurations` table (one row per repo) and
feeds RF-GATE-01 (exclusion paths), the webhook handler (push/PR triggers), and
the scan task (SAST/SCA engine toggles). System runtime values are READ-ONLY
because the thesis fixes them (RF-LLM-01: temperature=0, Qwen2.5-Coder-7B, etc.)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.core.config import settings as app_settings
from app.core.database import get_db
from app.core.gitlab_access import CONFIGURE_LEVEL, assert_repo_access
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
    project_context: bool
    project_context_budget: int


class ConfigurationUpdate(BaseModel):
    scan_sast_enabled: bool | None = None
    scan_sca_enabled: bool | None = None
    scan_on_push: bool | None = None
    scan_on_pr: bool | None = None
    severity_threshold: str | None = Field(default=None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    min_engine_confidence: str | None = Field(default=None, pattern="^(LOW|MEDIUM|HIGH)$")
    exclusion_paths: list[str] | None = None
    excluded_rules: list[str] | None = None
    project_context: bool | None = None
    # Upper bound keeps the block well inside the 8192 window next to the
    # system prompt, few-shot and target unit.
    project_context_budget: int | None = Field(default=None, ge=0, le=4096)


class SystemRuntimeResponse(BaseModel):
    """Runtime values fixed by the thesis — surfaced for transparency, not editable."""
    llm_endpoint: str
    llm_model: str
    llm_temperature: float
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
        project_context=c.project_context,
        project_context_budget=c.project_context_budget,
    )


# ── endpoints ────────────────────────────────────────────────────────────────


@router.get(
    "/repositories/{repository_id}/configuration",
    response_model=ConfigurationResponse,
)
def get_configuration(
    repository_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    repo = db.get(Repository, repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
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
    """Read-only runtime values. Temperature=0 and model name are design
    invariants (RF-LLM-01); surfaced here so operators can verify them."""
    return SystemRuntimeResponse(
        llm_endpoint=app_settings.ollama_url,
        llm_model=app_settings.llm_model,
        llm_temperature=0.0,  # Fixed by RF-LLM-01
        llm_num_ctx=app_settings.llm_num_ctx,
        llm_seed=app_settings.llm_seed,
        auto_publish_threshold=DEFAULT_AUTO_CONFIDENCE,
        gitlab_url=app_settings.gitlab_public_url,
    )
