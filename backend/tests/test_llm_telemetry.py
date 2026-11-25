"""Part-2 telemetry on each LLM invocation: tokens per prompt block, window
usage, declared confidence, run_id, VRAM. Logging only — the tests also pin
that a telemetry failure never changes the Patch the pipeline acts on."""

import json
from dataclasses import asdict
from unittest.mock import MagicMock, patch

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation import llm, vram
from app.remediation.llm import measure_prompt, propose_patch
from app.remediation.tokens import chat_prompt_tokens, count_tokens

UNIT = "def get(cur, uid):\n    cur.execute(f\"SELECT * FROM t WHERE id = {uid}\")\n"


def _f() -> Finding:
    return Finding(
        engine=FindingEngine.semgrep, severity=FindingSeverity.high, rule_id="sqli",
        cwe_id="CWE-89", cwe_name="SQL Injection", message="tainted SQL", file_path="app.py",
        start_line=2, end_line=2, language="python", raw_output={},
    )


def _ollama(content: str, prompt_eval_count=900, done_reason="stop"):
    resp = MagicMock(status_code=200, json=lambda: {
        "message": {"content": content}, "prompt_eval_count": prompt_eval_count,
        "eval_count": 120, "done_reason": done_reason,
    })
    resp.raise_for_status = MagicMock()
    return resp


def _valid(confidence=0.7) -> str:
    return json.dumps({
        "can_fix": True, "cwe": "CWE-89", "explanation": "parameterized",
        "fixed_code": "def get(cur, uid):\n    cur.execute('SELECT * FROM t WHERE id = ?', (uid,))\n",
        "change_summary": "bind", "confidence": confidence, "residual_risk": "",
    })


@patch("app.remediation.llm.httpx.post")
def test_invocation_records_blocks_window_and_confidence(mock_post):
    mock_post.return_value = _ollama(_valid())
    t = propose_patch(_f(), UNIT, few_shot_examples="EXAMPLE", run_id="run-1",
                      project_context="PROJECT").telemetry

    blocks = t["prompt_blocks"]
    assert set(blocks) == {"system", "few_shot", "target_unit", "security_context",
                           "project_context", "template"}
    assert sum(blocks.values()) == t["prompt_tokens"]
    assert blocks["target_unit"] == count_tokens(UNIT)
    assert blocks["project_context"] == count_tokens("PROJECT")
    assert t["window_ratio"] == round(t["prompt_tokens"] / t["num_ctx"], 4)
    assert t["run_id"] == "run-1"
    assert t["confidence"] == 0.7 and t["can_fix"] is True
    assert t["prompt_eval_count"] == 900


def test_prompt_tokens_count_the_full_chatml_prompt():
    system = llm._load_system_prompt()
    user = llm._render_user_prompt(_f(), UNIT, "", "english")
    assert measure_prompt(_f(), UNIT)["prompt_tokens"] == chat_prompt_tokens(system, user)


@patch("app.remediation.llm.httpx.post")
def test_measure_prompt_matches_the_invocation(mock_post):
    mock_post.return_value = _ollama(_valid())
    sent = propose_patch(_f(), UNIT, few_shot_examples="EX").telemetry
    dry = measure_prompt(_f(), UNIT, few_shot_examples="EX")
    assert dry["prompt_tokens"] == sent["prompt_tokens"]
    assert dry["prompt_blocks"] == sent["prompt_blocks"]


@patch("app.remediation.llm.httpx.post")
def test_pipeline_forced_abstention_declares_no_confidence(mock_post):
    mock_post.return_value = _ollama("not json")
    t = propose_patch(_f(), UNIT).telemetry
    assert t["failure"] == llm.MALFORMED
    assert t["confidence"] is None


@patch("app.remediation.llm.httpx.post")
def test_overflow_records_cause_and_tokens_needed(mock_post):
    mock_post.return_value = _ollama(_valid(), prompt_eval_count=8192)
    p = propose_patch(_f(), UNIT)
    assert p.failure == llm.CONTEXT_OVERFLOW
    assert p.telemetry["discard_cause"] == "exceeds_window"
    assert p.telemetry["tokens_needed"] == p.telemetry["prompt_tokens"]


@patch("app.remediation.llm.httpx.post")
def test_a_prompt_that_cannot_fit_is_discarded_before_the_call(mock_post):
    unit = "x = 1  # padding\n" * 4000
    p = propose_patch(_f(), unit)
    mock_post.assert_not_called()
    assert p.can_fix is False and p.failure == llm.CONTEXT_OVERFLOW
    assert p.telemetry["llm_called"] is False
    assert p.telemetry["tokens_needed"] == p.telemetry["prompt_tokens"] > p.telemetry["num_ctx"]
    assert p.telemetry["discard_cause"] == "exceeds_window"


@patch("app.remediation.llm.httpx.post")
def test_telemetry_failure_does_not_change_the_patch(mock_post, monkeypatch):
    mock_post.return_value = _ollama(_valid())
    baseline = propose_patch(_f(), UNIT)

    def boom(*_, **__):
        raise RuntimeError("tokenizer missing")

    monkeypatch.setattr(llm, "_measure", boom)
    monkeypatch.setattr(vram.shutil, "which", lambda _: None)
    degraded = propose_patch(_f(), UNIT)

    def decision_fields(p):
        return {k: v for k, v in asdict(p).items() if k != "telemetry"}

    assert decision_fields(degraded) == decision_fields(baseline)
    assert degraded.telemetry["measure_error"] == "tokenizer missing"


def test_vram_sampler_without_nvidia_smi_reports_nothing(monkeypatch):
    monkeypatch.setattr(vram.shutil, "which", lambda _: None)
    with vram.VramSampler() as v:
        pass
    assert v.as_dict() == {"vram_baseline_mib": None, "vram_peak_mib": None, "vram_total_mib": None}


def test_vram_sampler_keeps_the_peak(monkeypatch):
    class FakeProc:
        stdout = iter(["900, 12288\n", "5968, 12288\n", "garbage\n", "4100, 12288\n"])

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(vram.shutil, "which", lambda _: "nvidia-smi")
    monkeypatch.setattr(vram.subprocess, "Popen", lambda *a, **k: FakeProc())
    with vram.VramSampler() as v:
        v._reader.join()
    assert v.as_dict() == {"vram_baseline_mib": 900, "vram_peak_mib": 5968, "vram_total_mib": 12288}
