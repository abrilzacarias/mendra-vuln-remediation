"""Metric primitives shared by the census, the runner and the tables."""

from __future__ import annotations

import difflib
import re
from math import sqrt
from typing import Any

_Z95 = 1.959964
_TEST_PART = re.compile(r"^(tests?|testing)$")


def wilson(num: int, den: int) -> list[float] | None:
    """95% Wilson score interval. Unlike the normal approximation it stays
    inside [0, 1] and is informative at 0/n and n/n, which small samples hit."""
    if not den:
        return None
    p = num / den
    centre = (p + _Z95 ** 2 / (2 * den)) / (1 + _Z95 ** 2 / den)
    half = _Z95 * sqrt(p * (1 - p) / den + _Z95 ** 2 / (4 * den ** 2)) / (1 + _Z95 ** 2 / den)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def proportion(num: int, den: int) -> dict[str, Any]:
    return {"n": num, "of": den, "rate": round(num / den, 4) if den else None, "ci95": wilson(num, den)}


def diff_counts(old: str, new: str) -> tuple[int, int]:
    """(lines added, lines removed) between two file contents, like `git diff --numstat`."""
    added = removed = 0
    sm = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return added, removed


def is_test_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    return (any(_TEST_PART.match(p) for p in parts[:-1])
            or name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py")
