"""RF-LLM-01 — scrub exposed secrets out of the target unit before the LLM sees it.

Invariant 6 of the thesis treats untrusted inputs as data. For Gitleaks
findings specifically, the "data" IS the sensitive value we are trying to
remove from the repo — showing it to the LLM in cleartext would widen the
blast radius of the credential leak (Ollama logs prompts to disk by default
in some configs; a non-local Ollama puts it on the wire).

The LLM does not need the real value to produce a fix. Replacing it with a
labelled placeholder (`<REDACTED:{rule_id}>`) gives the model everything it
needs — variable name, type, surrounding structure — without ever handling
the credential itself.
"""

from __future__ import annotations

import re

from app.models.finding import Finding, FindingEngine

# Match a double- or single-quoted string literal, respecting backslash escapes.
# Deliberately simple: handles `"abc"`, `'abc'`, `"ab\"c"`, `'ab\'c'`. Multi-line
# triple-quoted strings are rare for credentials; if a finding points at one,
# over-redaction (we might miss them) is acceptable — the whole line gets
# rewritten by the fix anyway.
_QUOTED_LITERAL_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"' + r"|'(?:[^'\\]|\\.)*'"
)


REDACTION_MARKER = "<REDACTED:"


def redact_secrets_for_llm(unit_text: str, unit_start_line: int, finding: Finding) -> str:
    """Return `unit_text` with any string literal on the finding's line replaced
    by `"<REDACTED:{rule_id}>"`. No-op for engines other than Gitleaks.

    The real file on disk is untouched. Only the string sent to the LLM in the
    prompt is scrubbed. VAL-01, GATE-02 and apply_patch all keep operating on
    the real content.
    """
    if finding.engine != FindingEngine.gitleaks:
        return unit_text

    rule_id = finding.rule_id or "secret"
    placeholder = f'"<REDACTED:{rule_id}>"'

    # The finding's start_line is 1-indexed in the ORIGINAL FILE. The unit may
    # start at a later line, so translate to the unit's own 1-indexed numbering.
    secret_line_in_unit = finding.start_line - unit_start_line + 1
    if secret_line_in_unit <= 0:
        return unit_text

    lines = unit_text.splitlines(keepends=True)
    # end_line may differ from start_line for multi-line matches (keys on
    # several lines). Redact every line in the range to be safe.
    end_line_in_unit = finding.end_line - unit_start_line + 1

    for i in range(len(lines)):
        line_number = i + 1
        if secret_line_in_unit <= line_number <= end_line_in_unit:
            lines[i] = _QUOTED_LITERAL_RE.sub(placeholder, lines[i])

    return "".join(lines)
