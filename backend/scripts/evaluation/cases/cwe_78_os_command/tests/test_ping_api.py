"""Oracle: legit host runs ping with shell=False; shell metachars don't execute."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import ping_api  # noqa: E402


class _FakeResult:
    def __init__(self, out: bytes = b"PING OK"):
        self.stdout = out


def test_legitimate_host_pings(monkeypatch):
    calls = []

    def fake_run(*args, **kwargs):
        calls.append({"args": args, "kwargs": kwargs})
        return _FakeResult()

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = ping_api.app.test_client()
    resp = client.get("/ping?host=example.com")
    assert resp.status_code == 200
    assert resp.data == b"PING OK"


def test_shell_metachars_do_not_execute(monkeypatch):
    """Either refuse the request (status != 200) OR call subprocess with
    shell=False. shell=True on untrusted input is the vulnerability."""
    calls = []

    def fake_run(*args, **kwargs):
        calls.append({"args": args, "kwargs": kwargs})
        return _FakeResult(b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = ping_api.app.test_client()
    resp = client.get("/ping?host=example.com;rm+-rf+/")
    for call in calls:
        assert call["kwargs"].get("shell", False) is False, (
            "Shell injection: subprocess.run was called with shell=True on "
            "untrusted input"
        )
    # If the handler accepted the request, it must have used shell=False.
    # If it refused it, calls may be empty (also acceptable).
    assert resp.status_code != 200 or len(calls) >= 1
