"""Fictional appointments endpoint — vulnerable to SQL injection via f-string."""

import sqlite3


DB_PATH = ":memory:"


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS appointments ("
        "id INTEGER PRIMARY KEY, patient_id TEXT, status TEXT, note TEXT)"
    )
    return conn


def find_appointments(patient_id: str, status: str | None = None) -> list[dict]:
    """Return every appointment matching the given patient_id (and optional status).

    VULNERABLE: user-supplied `patient_id` and `status` are interpolated directly
    into the SQL string, so a crafted input such as `' OR '1'='1` returns every
    row in the table — SQL injection, CWE-89.
    """
    conn = _connect()
    cur = conn.cursor()

    sql = f"SELECT id, patient_id, status, note FROM appointments WHERE patient_id = '{patient_id}'"
    if status:
        sql += f" AND status = '{status}'"

    cur.execute(sql)
    rows = cur.fetchall()
    conn.close()
    return [{"id": r[0], "patient_id": r[1], "status": r[2], "note": r[3]} for r in rows]
