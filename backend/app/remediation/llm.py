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
from app.remediation.redact import REDACTION_MARKER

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
    # Ollama returns `prompt_eval_count` on every /api/chat response: the real
    # number of tokens the model consumed from the prompt. We carry it here so
    # the worker can persist it on the Patch row (useful for Chapter VI
    # analysis of "how close to the context window did we actually push?").
    # None when the field wasn't present (older Ollama, abstention path).
    prompt_tokens: int | None = None
    # Set when can_fix=false was forced by the pipeline rather than chosen by
    # the model (TIMEOUT / ERROR / CONTEXT_OVERFLOW / MALFORMED). Production
    # treats all of them as abstentions; Chapter VI must not count them as one.
    failure: str | None = None

    @classmethod
    def abstention(cls, reason: str, cwe: str = "", failure: str | None = None) -> "Patch":
        return cls(
            can_fix=False, cwe=cwe, explanation="", fixed_code="",
            change_summary="", confidence=0.0, residual_risk=reason, failure=failure,
        )


TIMEOUT = "timeout"
ERROR = "error"
CONTEXT_OVERFLOW = "context_overflow"
MALFORMED = "malformed"


@dataclass
class OllamaResult:
    """What `/api/chat` gives back, beyond just the string content.

    `prompt_eval_count` ≈ num_ctx means Ollama likely truncated our prompt from
    the start — the model got instructions with the system prompt or RAG
    partially cut. `done_reason == "length"` means the response itself was cut
    (hit num_predict or the remaining context budget). Both are caught by
    `propose_patch` and converted into explicit abstentions instead of silently
    publishing a patch generated under malformed conditions.
    """

    content: str
    prompt_eval_count: int | None
    eval_count: int | None
    done_reason: str | None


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
        result = _call_ollama(
            system_prompt,
            user_prompt,
            model=model or settings.llm_model,
            options_override=options_override,
        )
    except Exception as exc:
        log.error("llm.call_failed", error=str(exc))
        return Patch.abstention(
            f"LLM call failed: {exc}", cwe=finding.cwe_id or "",
            failure=TIMEOUT if isinstance(exc, httpx.TimeoutException) else ERROR,
        )

    # RF-LLM-01 context-overflow guards. Ollama truncates silently when the
    # prompt doesn't fit num_ctx — the model would produce a plausible-looking
    # JSON built on partially-mutilated instructions. Abstain instead.
    overflow_abstention = _detect_overflow(result, options_override, finding.cwe_id or "")
    if overflow_abstention is not None:
        return overflow_abstention

    patch = _parse_response(
        result.content, expected_cwe=finding.cwe_id or "",
        prompt_was_redacted=REDACTION_MARKER in target_unit,
    )
    patch.prompt_tokens = result.prompt_eval_count
    log.info(
        "llm.response",
        can_fix=patch.can_fix,
        confidence=patch.confidence,
        cwe=patch.cwe,
        prompt_eval_count=result.prompt_eval_count,
        eval_count=result.eval_count,
    )
    return patch


# Ollama is unreliable the moment prompt_eval_count gets close to num_ctx:
# the model answers based on a prompt that was silently clipped at the start.
# 0.98 leaves ~160 tokens of room on an 8192 window — barely enough for the
# response JSON, so anything above that is already compromised.
_OVERFLOW_THRESHOLD = 0.98


def _detect_overflow(
    result: OllamaResult, options_override: dict | None, cwe: str
) -> Patch | None:
    """Return an abstention Patch if the call hit a context-size failure, else None."""
    if result.done_reason == "length":
        log.warning(
            "llm.response_truncated",
            eval_count=result.eval_count,
            prompt_eval_count=result.prompt_eval_count,
        )
        return Patch.abstention(
            "Response was truncated (hit length limit) — context overflow",
            cwe=cwe, failure=CONTEXT_OVERFLOW,
        )

    num_ctx = (options_override or {}).get("num_ctx") or settings.llm_num_ctx
    if result.prompt_eval_count and num_ctx and \
            result.prompt_eval_count >= int(num_ctx * _OVERFLOW_THRESHOLD):
        log.warning(
            "llm.prompt_near_overflow",
            prompt_eval_count=result.prompt_eval_count,
            num_ctx=num_ctx,
        )
        return Patch.abstention(
            f"Prompt exceeded context window ({result.prompt_eval_count}/{num_ctx} tokens, "
            f"≥ {_OVERFLOW_THRESHOLD:.0%} threshold)",
            cwe=cwe, failure=CONTEXT_OVERFLOW,
        )
    return None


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
) -> OllamaResult:
    """POST /api/chat with format=json. Default: temperature=0 for determinism.
    options_override lets the eval harness sweep over sampling knobs.

    Returns an OllamaResult so callers can see prompt_eval_count and
    done_reason, which are what the overflow guards in propose_patch inspect.
    """
    url = f"{settings.ollama_url.rstrip('/')}/api/chat"
    options = {
        "temperature": 0,
        "top_p": 0.1,
        "num_ctx": settings.llm_num_ctx,
        # Fixed seed for reproducibility (bug D fix). The eval harness can
        # override to measure sampling variance across seeds.
        "seed": settings.llm_seed,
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
    return OllamaResult(
        content=data.get("message", {}).get("content", ""),
        prompt_eval_count=data.get("prompt_eval_count"),
        eval_count=data.get("eval_count"),
        done_reason=data.get("done_reason"),
    )


# ── response parsing + validation ────────────────────────────────────────────


_REQUIRED_KEYS = {
    "can_fix", "cwe", "explanation", "fixed_code",
    "change_summary", "confidence", "residual_risk",
}


def _parse_response(raw: str, expected_cwe: str, prompt_was_redacted: bool = True) -> Patch:
    if not raw or not raw.strip():
        return Patch.abstention("Empty response from model", cwe=expected_cwe, failure=MALFORMED)

    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        return Patch.abstention(f"Non-JSON response: {exc}", cwe=expected_cwe, failure=MALFORMED)

    if not isinstance(obj, dict):
        return Patch.abstention("Response was not a JSON object", cwe=expected_cwe, failure=MALFORMED)

    missing = _REQUIRED_KEYS - obj.keys()
    if missing:
        return Patch.abstention(f"Missing keys: {sorted(missing)}", cwe=expected_cwe, failure=MALFORMED)

    if not isinstance(obj["can_fix"], bool):
        return Patch.abstention("can_fix must be a boolean", cwe=expected_cwe, failure=MALFORMED)

    try:
        confidence = float(obj["confidence"])
    except (TypeError, ValueError):
        return Patch.abstention("confidence must be a number", cwe=expected_cwe, failure=MALFORMED)
    if not 0.0 <= confidence <= 1.0:
        return Patch.abstention(
            f"confidence {confidence} outside [0.0, 1.0]", cwe=expected_cwe, failure=MALFORMED
        )

    # RF-LLM-01 invariant: can_fix=true requires non-empty fixed_code
    if obj["can_fix"] and not str(obj["fixed_code"]).strip():
        return Patch.abstention(
            "can_fix=true but fixed_code is empty", cwe=expected_cwe, failure=MALFORMED
        )

    # Safety net for the redaction scheme (app/remediation/redact.py): if the
    # LLM echoed back the <REDACTED:...> placeholder instead of replacing it
    # with an env-var read, publishing fixed_code would write literal
    # "<REDACTED:...>" into the real file. Treat as abstention. Only when the
    # prompt was actually redacted: otherwise the marker is the model masking a
    # value on purpose (e.g. not logging a password) and the gates judge it.
    if prompt_was_redacted and REDACTION_MARKER in str(obj.get("fixed_code", "")):
        return Patch.abstention(
            "Model echoed the <REDACTED:…> placeholder; fix did not actually "
            "replace the exposed secret with an env-var read",
            cwe=expected_cwe, failure=MALFORMED,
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
