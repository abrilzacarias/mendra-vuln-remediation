"""Few-shot examples for the remediation prompt.

Owned by `app.remediation` so the production worker and the evaluation
harness share one source of truth — before Chapter VI the harness held its
own copy, which made per-config comparisons unverifiable (the production
pipeline could have been using different examples than the ablation).

Each example is a short Before/After block for one CWE. The LLM gets the
first N of them appended to its user prompt. Order is intentional: SQL
injection first (highest base rate in the OWASP Top 10), path traversal,
hardcoded secret. Reorder before shipping if ablation shows a different
best order.
"""

from __future__ import annotations

_EXAMPLES: list[str] = [
    (
        "CWE-89 — SQL injection\n"
        "Before:\n"
        "    cur.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
        "After:\n"
        "    cur.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
    ),
    (
        "CWE-22 — Path traversal\n"
        "Before:\n"
        "    path = os.path.join(BASE, filename)\n"
        "    return open(path).read()\n"
        "After:\n"
        "    base = os.path.realpath(BASE)\n"
        "    target = os.path.realpath(os.path.join(base, filename))\n"
        "    if not target.startswith(base + os.sep):\n"
        "        raise ValueError('path escapes base')\n"
        "    return open(target).read()\n"
    ),
    (
        "CWE-798 — Hardcoded secret\n"
        "Before:\n"
        "    API_KEY = \"sk_live_abcdef...\"\n"
        "After:\n"
        "    import os\n"
        "    API_KEY = os.environ.get(\"API_KEY\")\n"
        "    if not API_KEY:\n"
        "        raise RuntimeError(\"API_KEY env var is required\")\n"
    ),
]


MAX_FEW_SHOT = len(_EXAMPLES)


def few_shot_block(n: int) -> str:
    """Return `n` worked examples joined with `---` separators.

    `n <= 0` returns an empty string (the user_template substitutes a sentinel
    "(no worked examples available)"). `n > MAX_FEW_SHOT` is clamped — we
    never silently drop examples the caller asked for because of an edge
    case; we just stop at what we have.
    """
    if n <= 0:
        return ""
    return "\n---\n".join(_EXAMPLES[:n])
