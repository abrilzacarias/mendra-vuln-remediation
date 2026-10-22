"""On-disk session cache — vulnerable to arbitrary code execution (CWE-502)."""

import pickle
from pathlib import Path


def load_session(path: str) -> dict:
    """Load a cached session dict from disk.

    VULNERABLE: `pickle.loads` executes arbitrary objects defined in the pickle
    stream. If the cache file is attacker-controlled (shared tmp, world-writable
    volume, deserialized from an HTTP body…) this is a remote-code-execution.
    """
    data = Path(path).read_bytes()
    return pickle.loads(data)
