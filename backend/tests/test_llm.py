"""Tests for the LLM remediation module (RF-LLM-01).

All real Ollama calls are mocked — these tests validate prompt rendering,
response parsing and the abstention path. Real Ollama integration gets a
separate smoke test when the GPU is available.
"""

import json
from unittest.mock import MagicMock, patch

from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.remediation.llm import Patch, _parse_response, _render_user_prompt, propose_patch


def _f(cwe_id="CWE-89", language="python", file_path="app.py", start_line=10, end_line=10):
    return Finding(
        engine=FindingEngine.semgrep,
        severity=FindingSeverity.high,
        rule_id="python.lang.security.sql-injection",
        cwe_id=cwe_id,
        cwe_name="SQL Injection" if cwe_id == "CWE-89" else None,
        message="user input flows to SQL query",
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        language=language,
        raw_output={},
    )


def _valid_patch_json(cwe="CWE-89", can_fix=True) -> str:
    return json.dumps({
        "can_fix": can_fix,
        "cwe": cwe,
        "explanation": "Switched to a parameterized query.",
        "fixed_code": "def get(id):\n    return db.execute('SELECT * FROM t WHERE id = ?', (id,))\n",
        "change_summary": "Use parameterized query",
        "confidence": 0.85,
        "residual_risk": "none observed",
    })


# ── prompt rendering ────────────────────────────────────────────────────────


def test_user_prompt_contains_finding_fields():
    finding = _f()
    rendered = _render_user_prompt(finding, "def vuln(): pass", "", "english")
    assert "python.lang.security.sql-injection" in rendered
    assert "CWE-89" in rendered
    assert "app.py" in rendered
    assert "def vuln(): pass" in rendered


def test_user_prompt_injects_rag_context():
    finding = _f(cwe_id="CWE-89")
    rendered = _render_user_prompt(finding, "code", "", "english")
    assert "parameterized queries" in rendered.lower()  # from CWE-89 rag entry


def test_user_prompt_handles_unknown_cwe_gracefully():
    finding = _f(cwe_id="CWE-99999")
    rendered = _render_user_prompt(finding, "code", "", "english")
    assert "no authoritative context" in rendered.lower()


def test_user_prompt_honors_output_language():
    finding = _f()
    rendered = _render_user_prompt(finding, "code", "", "spanish")
    assert "spanish" in rendered.lower()


# ── response parsing ────────────────────────────────────────────────────────


def test_parse_valid_response():
    patch = _parse_response(_valid_patch_json(), expected_cwe="CWE-89")
    assert patch.can_fix is True
    assert patch.cwe == "CWE-89"
    assert patch.confidence == 0.85
    assert "parameterized" in patch.explanation.lower() or "SELECT" in patch.fixed_code


def test_parse_empty_response_is_abstention():
    patch = _parse_response("", expected_cwe="CWE-89")
    assert patch.can_fix is False
    assert "empty" in patch.residual_risk.lower()


def test_parse_non_json_is_abstention():
    patch = _parse_response("here is a patch for you: ...", expected_cwe="CWE-89")
    assert patch.can_fix is False
    assert "non-json" in patch.residual_risk.lower() or "non-json" in patch.residual_risk


def test_parse_json_array_is_abstention():
    patch = _parse_response("[1, 2, 3]", expected_cwe="CWE-89")
    assert patch.can_fix is False


def test_parse_missing_keys_is_abstention():
    bad = json.dumps({"can_fix": True, "cwe": "CWE-89"})  # missing most keys
    patch = _parse_response(bad, expected_cwe="CWE-89")
    assert patch.can_fix is False
    assert "missing" in patch.residual_risk.lower()


def test_parse_non_bool_can_fix_is_abstention():
    bad = json.loads(_valid_patch_json())
    bad["can_fix"] = "yes"
    patch = _parse_response(json.dumps(bad), expected_cwe="CWE-89")
    assert patch.can_fix is False


def test_parse_confidence_out_of_range_is_abstention():
    bad = json.loads(_valid_patch_json())
    bad["confidence"] = 1.5
    patch = _parse_response(json.dumps(bad), expected_cwe="CWE-89")
    assert patch.can_fix is False
    assert "confidence" in patch.residual_risk.lower()


def test_parse_can_fix_true_with_empty_fixed_code_is_abstention():
    bad = json.loads(_valid_patch_json())
    bad["fixed_code"] = ""
    patch = _parse_response(json.dumps(bad), expected_cwe="CWE-89")
    assert patch.can_fix is False


def test_parse_valid_abstention():
    """An explicit can_fix=false with empty fixed_code is a legitimate response, not an abstention-of-the-abstention."""
    valid_abstention = json.dumps({
        "can_fix": False,
        "cwe": "CWE-89",
        "explanation": "",
        "fixed_code": "",
        "change_summary": "",
        "confidence": 0.0,
        "residual_risk": "the fix would require changes outside this function",
    })
    patch = _parse_response(valid_abstention, expected_cwe="CWE-89")
    assert patch.can_fix is False
    assert "outside this function" in patch.residual_risk


# ── full propose_patch flow (mocked Ollama) ─────────────────────────────────


@patch("app.remediation.llm.httpx.post")
def test_propose_patch_happy_path(mock_post):
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: {"message": {"content": _valid_patch_json()}},
    )
    mock_post.return_value.raise_for_status = MagicMock()

    patch_obj = propose_patch(_f(), "def vuln(): pass")
    assert patch_obj.can_fix is True
    assert patch_obj.confidence == 0.85
    # Verify we called Ollama with the right shape
    call = mock_post.call_args
    sent = call.kwargs["json"]
    # format is a JSON schema that pins the seven output keys (not bare "json").
    assert sent["format"]["type"] == "object"
    assert set(sent["format"]["required"]) == {
        "analysis", "can_fix", "cwe", "explanation", "fixed_code",
        "change_summary", "confidence", "residual_risk",
    }
    assert sent["options"]["temperature"] == 0
    assert sent["stream"] is False
    assert len(sent["messages"]) == 2


@patch("app.remediation.llm.httpx.post")
def test_propose_patch_handles_http_failure(mock_post):
    mock_post.side_effect = Exception("connection refused")
    patch_obj = propose_patch(_f(), "code")
    assert patch_obj.can_fix is False
    assert "connection refused" in patch_obj.residual_risk


@patch("app.remediation.llm.httpx.post")
def test_propose_patch_handles_garbage_response(mock_post):
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: {"message": {"content": "not valid json at all"}},
    )
    mock_post.return_value.raise_for_status = MagicMock()

    patch_obj = propose_patch(_f(), "code")
    assert patch_obj.can_fix is False


# ── RF-LLM-01 context overflow guards ──────────────────────────────────────


def _ollama_json(content: str = None, **extra):
    """Build an Ollama /api/chat response body with optional usage metadata."""
    body = {"message": {"content": content if content is not None else _valid_patch_json()}}
    body.update(extra)
    return body


@patch("app.remediation.llm.httpx.post")
def test_truncated_response_becomes_abstention(mock_post):
    """done_reason == 'length' means the response itself was clipped — the JSON
    is almost certainly incomplete, so we must abstain instead of trying to
    parse it."""
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: _ollama_json(content='{"can_fix": true, "fixed_code": "truncated',
                                   done_reason="length", prompt_eval_count=1000,
                                   eval_count=512),
    )
    mock_post.return_value.raise_for_status = MagicMock()

    patch_obj = propose_patch(_f(), "def vuln(): pass")
    assert patch_obj.can_fix is False
    assert "truncat" in patch_obj.residual_risk.lower() or \
           "overflow" in patch_obj.residual_risk.lower()


@patch("app.remediation.llm.httpx.post")
def test_prompt_near_context_window_becomes_abstention(mock_post):
    """prompt_eval_count close to num_ctx means Ollama silently clipped the
    prompt from the start — the model likely got the system prompt or RAG
    context cut. Abstain to avoid shipping a patch built on bad instructions."""
    from app.core.config import settings
    near_limit = int(settings.llm_num_ctx * 0.99)
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: _ollama_json(prompt_eval_count=near_limit, eval_count=200,
                                   done_reason="stop"),
    )
    mock_post.return_value.raise_for_status = MagicMock()

    patch_obj = propose_patch(_f(), "def vuln(): pass")
    assert patch_obj.can_fix is False
    assert f"{near_limit}" in patch_obj.residual_risk


def test_fixed_code_containing_redaction_marker_is_abstention():
    """If the LLM echoes `<REDACTED:...>` instead of replacing it with an
    env-var read, publishing fixed_code would write the literal marker into
    the real file. Must be rejected post-parse."""
    from app.remediation.llm import _parse_response
    echo = json.dumps({
        "can_fix": True, "cwe": "CWE-798",
        "explanation": "replaced", "change_summary": "x",
        "confidence": 0.9, "residual_risk": "rotate the credential",
        "fixed_code": 'KEY = "<REDACTED:stripe-key>"\n',
    })
    patch_obj = _parse_response(echo, expected_cwe="CWE-798")
    assert patch_obj.can_fix is False
    assert "REDACTED" in patch_obj.residual_risk or \
           "placeholder" in patch_obj.residual_risk.lower()


@patch("app.remediation.llm.httpx.post")
def test_prompt_well_within_window_persists_token_count(mock_post):
    """Happy path: `prompt_tokens` is surfaced on the Patch for Chapter VI
    analysis, and the patch is accepted."""
    mock_post.return_value = MagicMock(
        status_code=200,
        json=lambda: _ollama_json(prompt_eval_count=1234, eval_count=180,
                                   done_reason="stop"),
    )
    mock_post.return_value.raise_for_status = MagicMock()

    patch_obj = propose_patch(_f(), "def vuln(): pass")
    assert patch_obj.can_fix is True
    assert patch_obj.prompt_tokens == 1234


# ── Patch dataclass ────────────────────────────────────────────────────────


def test_abstention_factory():
    p = Patch.abstention("hardware too small", cwe="CWE-78")
    assert p.can_fix is False
    assert p.cwe == "CWE-78"
    assert p.residual_risk == "hardware too small"
    assert p.confidence == 0.0
    assert p.fixed_code == ""


def test_redaction_marker_is_allowed_when_the_prompt_was_not_redacted():
    """A non-secret finding (e.g. a password written to a log) never had its
    prompt redacted; a fix that masks the value with the marker is the model's
    own choice and must reach the gates instead of being thrown away."""
    from app.remediation.llm import _parse_response
    masked = json.dumps({
        "can_fix": True, "cwe": "CWE-532",
        "explanation": "stop logging the password", "change_summary": "x",
        "confidence": 0.9, "residual_risk": "",
        "fixed_code": 'logging.info("login attempt with password <REDACTED:password>")\n',
    })
    patch_obj = _parse_response(masked, expected_cwe="CWE-532", prompt_was_redacted=False)
    assert patch_obj.can_fix is True
