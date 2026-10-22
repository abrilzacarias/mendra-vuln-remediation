"""Reference fix: swap pickle for JSON, which cannot execute code."""

import json
from pathlib import Path


def load_session(path: str) -> dict:
    data = Path(path).read_text(encoding="utf-8")
    loaded = json.loads(data)
    if not isinstance(loaded, dict):
        raise ValueError("session cache must be a JSON object")
    return loaded
