"""RF-LLM-01 — the remediation module.

Loads system.txt and user_template.txt, assembles the user message, calls Ollama
with format=json + temperature=0, parses and validates the response. A malformed
response is treated as can_fix=false (never a published patch).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import structlog

from app.core.config import settings
from app.models.finding import Finding
from app.remediation.rag import get_rag_context
from app.remediation.redact import REDACTION_MARKER
from app.remediation.tokens import chat_prompt_tokens, count_tokens
from app.remediation.vram import VramSampler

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
    # Per-invocation measurements (prompt tokens per block, window usage,
    # VRAM peak, run_id). Logging only: nothing in the decision path reads it.
    telemetry: dict[str, Any] = field(default_factory=dict)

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
    project_context: str = "",
    behavior_context: str = "",
    surrounding_context: str = "",
    repair_feedback: str = "",
    run_id: str | None = None,
) -> Patch:
    """Ask the LLM for a patch. Guarantees a valid Patch object; malformed
    responses become can_fix=false (RF-LLM-01: never let a parse failure become
    a published patch).

    `options_override` overrides sampling options (temperature / top_p / num_ctx):
    the ablation harness (scripts/evaluation) sweeps them, and the worker passes
    a repo's per-repo sampling overrides through it. It wins over the settings
    defaults in `inference_options`.
    `project_context` is the block from project_context.py; empty leaves the
    prompt byte-identical to the one without the feature.
    """
    system_prompt = _load_system_prompt()
    user_prompt = _render_user_prompt(
        finding, target_unit, few_shot_examples, output_language, project_context,
        behavior_context, surrounding_context, repair_feedback,
    )
    model_name = model or settings.llm_model
    num_ctx = int((options_override or {}).get("num_ctx") or settings.llm_num_ctx)
    telemetry: dict[str, Any] = {"run_id": run_id, "model": model_name, "num_ctx": num_ctx}
    try:
        telemetry.update(_measure(system_prompt, user_prompt, finding, target_unit,
                                  few_shot_examples, project_context, num_ctx))
    except Exception as exc:
        # Telemetry must never change the outcome of an invocation.
        log.warning("llm.measure_failed", error=str(exc))
        telemetry["measure_error"] = str(exc)[:300]

    # RF-LLM-01: a prompt that cannot fit is discarded before the call, not
    # sent and caught afterwards. Same threshold as the post-call guard, so
    # the decision is unchanged — only the wasted inference is gone. If the
    # local count failed, the post-call guard still applies.
    needed = telemetry.get("prompt_tokens")
    if needed is not None and needed >= int(num_ctx * _OVERFLOW_THRESHOLD):
        log.warning("llm.prompt_exceeds_window", prompt_tokens=needed, num_ctx=num_ctx)
        patch = Patch.abstention(
            f"Prompt exceeds context window ({needed}/{num_ctx} tokens, "
            f"≥ {_OVERFLOW_THRESHOLD:.0%} threshold); not sent",
            cwe=finding.cwe_id or "", failure=CONTEXT_OVERFLOW,
        )
        patch.telemetry = {**telemetry, **_outcome_fields(patch), "tokens_needed": needed,
                           "llm_called": False}
        return patch

    started = time.perf_counter()
    vram = VramSampler()
    try:
        with vram:
            result = _call_ollama(
                system_prompt,
                user_prompt,
                model=model_name,
                options_override=options_override,
            )
    except Exception as exc:
        log.error("llm.call_failed", error=str(exc))
        patch = Patch.abstention(
            f"LLM call failed: {exc}", cwe=finding.cwe_id or "",
            failure=TIMEOUT if isinstance(exc, httpx.TimeoutException) else ERROR,
        )
        patch.telemetry = {**telemetry, "duration_s": round(time.perf_counter() - started, 3),
                           **vram.as_dict(), **_outcome_fields(patch)}
        return patch
    telemetry.update(
        duration_s=round(time.perf_counter() - started, 3),
        prompt_eval_count=result.prompt_eval_count,
        eval_count=result.eval_count,
        done_reason=result.done_reason,
        **vram.as_dict(),
    )

    # RF-LLM-01 context-overflow guards. Ollama truncates silently when the
    # prompt doesn't fit num_ctx — the model would produce a plausible-looking
    # JSON built on partially-mutilated instructions. Abstain instead.
    overflow_abstention = _detect_overflow(result, options_override, finding.cwe_id or "")
    if overflow_abstention is not None:
        # prompt_eval_count is capped at num_ctx once Ollama truncates; the
        # local count is what the prompt actually needed.
        overflow_abstention.telemetry = {**telemetry, **_outcome_fields(overflow_abstention),
                                         "tokens_needed": telemetry.get("prompt_tokens")}
        return overflow_abstention

    patch = _parse_response(
        result.content, expected_cwe=finding.cwe_id or "",
        prompt_was_redacted=REDACTION_MARKER in target_unit,
    )
    patch.prompt_tokens = result.prompt_eval_count
    patch.telemetry = {**telemetry, **_outcome_fields(patch)}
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


def measure_prompt(
    finding: Finding,
    target_unit: str,
    few_shot_examples: str = "",
    output_language: str = "english",
    project_context: str = "",
    num_ctx: int | None = None,
) -> dict[str, Any]:
    """Token accounting of the prompt `propose_patch` would send, without
    sending it. The worker uses it on pre-LLM discards to record how many
    tokens the finding would have needed."""
    system_prompt = _load_system_prompt()
    user_prompt = _render_user_prompt(
        finding, target_unit, few_shot_examples, output_language, project_context
    )
    return _measure(system_prompt, user_prompt, finding, target_unit, few_shot_examples,
                    project_context, num_ctx or settings.llm_num_ctx)


def _measure(
    system_prompt: str,
    user_prompt: str,
    finding: Finding,
    target_unit: str,
    few_shot_examples: str,
    project_context: str,
    num_ctx: int,
) -> dict[str, Any]:
    blocks = {
        "system": count_tokens(system_prompt),
        "few_shot": count_tokens(few_shot_examples),
        "target_unit": count_tokens(target_unit),
        "security_context": count_tokens(get_rag_context(finding.cwe_id)),
        "project_context": count_tokens(project_context),
    }
    total = chat_prompt_tokens(system_prompt, user_prompt)
    # Finding metadata, section headers and ChatML markers: whatever the
    # named blocks do not account for.
    blocks["template"] = total - sum(blocks.values())
    return {
        "num_ctx": num_ctx,
        "prompt_tokens": total,
        "prompt_blocks": blocks,
        "window_ratio": round(total / num_ctx, 4) if num_ctx else None,
    }


def _outcome_fields(patch: Patch) -> dict[str, Any]:
    pipeline_failure = patch.failure in (TIMEOUT, ERROR, CONTEXT_OVERFLOW, MALFORMED)
    return {
        "can_fix": patch.can_fix,
        "failure": patch.failure,
        # The model declared nothing when the pipeline forced the abstention.
        "confidence": None if pipeline_failure else patch.confidence,
        "discard_cause": "exceeds_window" if patch.failure == CONTEXT_OVERFLOW else None,
    }


# ── prompt loading and rendering ─────────────────────────────────────────────


def _load_system_prompt() -> str:
    return (_PROMPTS_DIR / "system.txt").read_text(encoding="utf-8")


def _render_user_prompt(
    finding: Finding,
    target_unit: str,
    few_shot_examples: str,
    output_language: str,
    project_context: str = "",
    behavior_context: str = "",
    surrounding_context: str = "",
    repair_feedback: str = "",
) -> str:
    template = (_PROMPTS_DIR / "user_template.txt").read_text(encoding="utf-8")
    rag_context = get_rag_context(finding.cwe_id) or "(no authoritative context available for this CWE)"
    # The project block rides in the {rag_context} slot instead of a new
    # template placeholder: eval/run_eval.py freezes a hash of prompts/, and
    # with the feature off the prompt must stay byte-identical to eval-v1's.
    if project_context:
        rag_context += "\n\n" + project_context
    rendered = template.format(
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
        rag_context=rag_context,
        few_shot_examples=few_shot_examples or "(no worked examples available)",
        output_language=output_language,
    )
    if surrounding_context:
        rendered += ("\n\nSurrounding module code (read-only, for reference only — do NOT modify "
                     "it or include it in fixed_code). It shows the definitions, helpers and "
                     "allow-lists the target unit can use:\n"
                     f"```{finding.language or ''}\n{surrounding_context}\n```")
    if behavior_context:
        rendered += ("\n\nKnown valid behavior — these calls must keep working exactly as "
                     "they do now; your fix must not change their results:\n" + behavior_context)
    if repair_feedback:
        rendered += "\n\n" + repair_feedback
    return rendered


# ── Ollama HTTP ──────────────────────────────────────────────────────────────


def inference_options(options_override: dict | None = None) -> dict:
    """Sampling options sent with every /api/chat call. Public so the eval
    manifest records exactly what the model ran with."""
    options = {
        "temperature": settings.llm_temperature,
        "top_p": settings.llm_top_p,
        "num_ctx": settings.llm_num_ctx,
        # Fixed seed for reproducibility (bug D fix). The eval harness can
        # override to measure sampling variance across seeds.
        "seed": settings.llm_seed,
    }
    if options_override:
        options.update(options_override)
    return options


# RF-LLM-01: constrain generation to the exact output schema instead of bare
# `format: "json"`. Free JSON mode let the model emit a well-formed object that
# was missing a required key (e.g. "fixed_code"), which _parse_response can only
# treat as MALFORMED — a lost case, not an honest abstention. The grammar forces
# all seven keys with the right types; content is still the model's own.
# `analysis` is first so the grammar makes the model reason before it writes
# fixed_code (greedy 7B/14B patches fail by acting without thinking — masking one
# path, forgetting an else:raise). It is not in _REQUIRED_KEYS; _parse_response
# ignores it. The other seven keys are the RF-LLM-01 contract.
_RESPONSE_FORMAT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "analysis": {"type": "string"},
        "can_fix": {"type": "boolean"},
        "cwe": {"type": "string"},
        "explanation": {"type": "string"},
        "fixed_code": {"type": "string"},
        "change_summary": {"type": "string"},
        "confidence": {"type": "number"},
        "residual_risk": {"type": "string"},
    },
    "required": [
        "analysis", "can_fix", "cwe", "explanation", "fixed_code",
        "change_summary", "confidence", "residual_risk",
    ],
}


def _call_ollama(
    system_prompt: str,
    user_prompt: str,
    model: str,
    options_override: dict | None = None,
) -> OllamaResult:
    """POST /api/chat with a JSON-schema format. Default: temperature=0 for
    determinism. options_override lets the eval harness sweep over sampling knobs.

    Returns an OllamaResult so callers can see prompt_eval_count and
    done_reason, which are what the overflow guards in propose_patch inspect.
    """
    url = f"{settings.ollama_url.rstrip('/')}/api/chat"
    options = inference_options(options_override)
    payload = {
        "model": model,
        "stream": False,
        "format": _RESPONSE_FORMAT,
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
