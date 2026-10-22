"""RF-LLM-01 — the remediation module.

Loads system.txt and user_template.txt, assembles the user message, calls Ollama
with format=json + temperature=0, parses and validates the response. A malformed
response is treated as can_fix=false (never a published patch).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import httpx
import structlog

from app.core.config import settings
from app.models.finding import Finding
from app.remediation.rag import get_rag_context

log = structlog.get_logger()

_PROMPTS_DIR = Path(__file__).parent / "prompts"


@dataclass
class Patch:
    """RF-LLM-01 output schema. Mirrors the JSON object the model must return."""

    can_fix: bool
    cwe: str
    explanation: str
    fixed_code: str
    change_summary: str
    confidence: float
    residual_risk: str

    @classmethod
    def abstention(cls, reason: str, cwe: str = "") -> "Patch":
        return cls(
            can_fix=False, cwe=cwe, explanation="", fixed_code="",
            change_summary="", confidence=0.0, residual_risk=reason,
        )


def propose_patch(
    finding: Finding,
    target_unit: str,
    few_shot_examples: str = "",
    output_language: str = "english",
    model: str | None = None,
    options_override: dict | None = None,
) -> Patch:
    """Ask the LLM for a patch. Guarantees a valid Patch object; malformed
    responses become can_fix=false (RF-LLM-01: never let a parse failure become
    a published patch).

    `options_override` is used by the ablation harness (scripts/evaluation) to
    sweep temperature / top_p / num_ctx without touching the production path.
    """
    system_prompt = _load_system_prompt()
    user_prompt = _render_user_prompt(finding, target_unit, few_shot_examples, output_language)

    try:
        raw = _call_ollama(
            system_prompt,
            user_prompt,
            model=model or settings.llm_model,
            options_override=options_override,
        )
    except Exception as exc:
        log.error("llm.call_failed", error=str(exc))
        return Patch.abstention(f"LLM call failed: {exc}", cwe=finding.cwe_id or "")

    patch = _parse_response(raw, expected_cwe=finding.cwe_id or "")
    log.info("llm.response", can_fix=patch.can_fix, confidence=patch.confidence,
             cwe=patch.cwe)
    return patch


# ── prompt loading and rendering ─────────────────────────────────────────────


def _load_system_prompt() -> str:
    return (_PROMPTS_DIR / "system.txt").read_text(encoding="utf-8")


def _render_user_prompt(
    finding: Finding, target_unit: str, few_shot_examples: str, output_language: str
) -> str:
    template = (_PROMPTS_DIR / "user_template.txt").read_text(encoding="utf-8")
    rag_context = get_rag_context(finding.cwe_id)
    return template.format(
        engine=finding.engine.value,
        rule_id=finding.rule_id,
        cwe_id=finding.cwe_id or "unknown",
        cwe_name=finding.cwe_name or "",
        severity=finding.severity.value,
        engine_message=finding.message,
        file_path=finding.file_path,
        start_line=finding.start_line,
        end_line=finding.end_line,
        language=finding.language or "",
        fenced_target_unit=f"```{finding.language or ''}\n{target_unit}\n```",
        rag_context=rag_context or "(no authoritative context available for this CWE)",
        few_shot_examples=few_shot_examples or "(no worked examples available)",
        output_language=output_language,
    )


# ── Ollama HTTP ──────────────────────────────────────────────────────────────


def _call_ollama(
    system_prompt: str,
    user_prompt: str,
    model: str,
    options_override: dict | None = None,
) -> str:
    """POST /api/chat with format=json. Default: temperature=0 for determinism.
    options_override lets the eval harness sweep over sampling knobs."""
    url = f"{settings.ollama_url.rstrip('/')}/api/chat"
    options = {
        "temperature": 0,
        "top_p": 0.1,
        "num_ctx": settings.llm_num_ctx,
    }
    if options_override:
        options.update(options_override)
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "options": options,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    log.info("llm.request", model=model, user_prompt_chars=len(user_prompt))
    resp = httpx.post(url, json=payload, timeout=settings.llm_timeout_seconds)
    resp.raise_for_status()
    data = resp.json()
    return data.get("message", {}).get("content", "")


# ── response parsing + validation ────────────────────────────────────────────


_REQUIRED_KEYS = {
    "can_fix", "cwe", "explanation", "fixed_code",
    "change_summary", "confidence", "residual_risk",
}


def _parse_response(raw: str, expected_cwe: str) -> Patch:
    if not raw or not raw.strip():
        return Patch.abstention("Empty response from model", cwe=expected_cwe)

    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        return Patch.abstention(f"Non-JSON response: {exc}", cwe=expected_cwe)

    if not isinstance(obj, dict):
        return Patch.abstention("Response was not a JSON object", cwe=expected_cwe)

    missing = _REQUIRED_KEYS - obj.keys()
    if missing:
        return Patch.abstention(f"Missing keys: {sorted(missing)}", cwe=expected_cwe)

    if not isinstance(obj["can_fix"], bool):
        return Patch.abstention("can_fix must be a boolean", cwe=expected_cwe)

    try:
        confidence = float(obj["confidence"])
    except (TypeError, ValueError):
        return Patch.abstention("confidence must be a number", cwe=expected_cwe)
    if not 0.0 <= confidence <= 1.0:
        return Patch.abstention(
            f"confidence {confidence} outside [0.0, 1.0]", cwe=expected_cwe
        )

    # RF-LLM-01 invariant: can_fix=true requires non-empty fixed_code
    if obj["can_fix"] and not str(obj["fixed_code"]).strip():
        return Patch.abstention(
            "can_fix=true but fixed_code is empty", cwe=expected_cwe
        )

    return Patch(
        can_fix=obj["can_fix"],
        cwe=str(obj["cwe"]),
        explanation=str(obj["explanation"]),
        fixed_code=str(obj["fixed_code"]),
        change_summary=str(obj["change_summary"]),
        confidence=confidence,
        residual_risk=str(obj["residual_risk"]),
    )
