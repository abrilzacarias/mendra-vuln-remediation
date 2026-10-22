"""Maintainer's reference fix: parameterized query."""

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
    conn = _connect()
    cur = conn.cursor()

    if status:
        sql = "SELECT id, patient_id, status, note FROM appointments WHERE patient_id = ? AND status = ?"
        params = (patient_id, status)
    else:
        sql = "SELECT id, patient_id, status, note FROM appointments WHERE patient_id = ?"
        params = (patient_id,)

    cur.execute(sql, params)
    rows = cur.fetchall()
    conn.close()
    return [{"id": r[0], "patient_id": r[1], "status": r[2], "note": r[3]} for r in rows]
