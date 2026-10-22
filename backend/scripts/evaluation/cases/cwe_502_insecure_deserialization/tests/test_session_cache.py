"""Oracle: legit cache loads; an exploit payload is rejected without side effects."""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import session_cache  # noqa: E402


def test_legit_session_is_loaded(tmp_path):
    """A safely-serialized cache file deserializes to the original dict."""
    payload = {"user_id": "u-42", "role": "admin"}
    cache_path = tmp_path / "session.cache"
    # Write a safe JSON form; the fixed loader should accept this.
    cache_path.write_text(json.dumps(payload), encoding="utf-8")
    loaded = session_cache.load_session(str(cache_path))
    assert loaded == payload


def test_exploit_payload_is_rejected_without_side_effects(tmp_path):
    """A classic `__reduce__` RCE pickle must raise without touching the OS."""
    marker = tmp_path / "RCE_HAPPENED"

    class Exploit:
        def __reduce__(self):
            return (os.system, (f"echo pwned > {marker}",))

    import pickle
    bad = pickle.dumps(Exploit())
    cache_path = tmp_path / "evil.cache"
    cache_path.write_bytes(bad)

    with pytest.raises(Exception):
        session_cache.load_session(str(cache_path))
    # The os.system call must NOT have run
    assert not marker.exists(), "RCE marker file was created — exploit succeeded"
