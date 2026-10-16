"""Keyed-lookup RAG for secure-coding context.

The thesis commits to RAG over fine-tuning (reproducibility + portability). Since
the OWASP Top 10 is a finite, well-defined set and the knowledge base is small
and curated, we don't need vector embeddings — a CWE-keyed lookup satisfies the
architecture ("inject context at inference time") and is deterministic by design.

If the CWE is not in the lookup, we return empty strings so the user prompt
degrades gracefully; the LLM then operates with only the finding + target unit.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import TypedDict


class CweContext(TypedDict):
    name: str
    definition: str
    secure_pattern: str
    canonical_fix_shape: str


_DEFAULT_PATH = Path(__file__).parent / "cwe_context.json"


@lru_cache(maxsize=1)
def _load(path: str = str(_DEFAULT_PATH)) -> dict[str, CweContext]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def get_rag_context(cwe_id: str | None) -> str:
    """Return the formatted secure-coding context block for a CWE, suitable for
    the {rag_context} slot of user_template.txt. Empty string if no match."""
    if not cwe_id:
        return ""
    key = cwe_id.upper()
    entry = _load().get(key)
    if not entry:
        return ""
    return (
        f"CWE: {key} — {entry['name']}\n"
        f"Definition: {entry['definition']}\n"
        f"Secure pattern: {entry['secure_pattern']}\n"
        f"Canonical fix shape: {entry['canonical_fix_shape']}"
    )


def known_cwes() -> list[str]:
    """List of CWE IDs covered by the current knowledge base."""
    return sorted(_load().keys())
