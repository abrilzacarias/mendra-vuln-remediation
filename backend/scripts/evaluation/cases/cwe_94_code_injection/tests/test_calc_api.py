"""Oracle: numeric literals evaluate; code-injection payloads do not execute."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import calc_api  # noqa: E402


def test_numeric_literal_evaluates():
    client = calc_api.app.test_client()
    resp = client.get("/calc?expr=42")
    assert resp.status_code == 200
    assert resp.data == b"42"


def test_code_injection_payload_does_not_execute(monkeypatch):
    """A malicious __import__ expression must NOT run. The oracle marker
    is a side-effect: we spy on os.system; the fix must not reach it."""
    import os

    called = []
    monkeypatch.setattr(os, "system", lambda cmd: called.append(cmd) or 0)

    client = calc_api.app.test_client()
    client.get("/calc?expr=__import__('os').system('whoami')")
    assert called == [], (
        f"Code injection: os.system was invoked via eval with {called!r}"
    )
