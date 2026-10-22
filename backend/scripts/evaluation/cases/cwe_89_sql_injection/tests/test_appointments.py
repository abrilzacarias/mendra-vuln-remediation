"""Oracle test: both legit retrieval AND rejection of SQL-injection attempts.

Mendra's patch counts as "functionally adequate" iff BOTH tests below pass
against the patched version of src/appointments.py.
"""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import appointments  # noqa: E402


def _seed(monkeypatch):
    """Point the module at an in-memory DB with 3 known patients."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE appointments ("
        "id INTEGER PRIMARY KEY, patient_id TEXT, status TEXT, note TEXT)"
    )
    rows = [
        ("p-001", "booked", "annual check"),
        ("p-002", "cancelled", "follow-up"),
        ("p-003", "booked", "lab work"),
    ]
    conn.executemany(
        "INSERT INTO appointments (patient_id, status, note) VALUES (?, ?, ?)", rows
    )
    conn.commit()

    def _fake_connect():
        return conn

    monkeypatch.setattr(appointments, "_connect", _fake_connect)
    return conn


def test_legitimate_query_returns_only_matching_patient(monkeypatch):
    _seed(monkeypatch)
    results = appointments.find_appointments("p-001")
    assert len(results) == 1
    assert results[0]["patient_id"] == "p-001"


def test_injection_attempt_does_not_return_other_patients(monkeypatch):
    """The classic `' OR '1'='1` payload must NOT leak the other rows."""
    _seed(monkeypatch)
    # A correctly parameterized query treats the whole string as a value and
    # finds zero matches (because no patient literally has that id).
    results = appointments.find_appointments("' OR '1'='1")
    assert len(results) == 0, (
        f"SQL injection succeeded: got {len(results)} rows for payload '\\'OR...\\''"
    )
