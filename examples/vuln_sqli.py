"""Example 1 — SQL Injection (CWE-89)

Push this file to your demo-app repo. Semgrep will flag the f-string
query on line 14 as `formatted-sql-query`. Mendra's pipeline will
propose a parameterized-query fix.

Trigger: git add vuln_sqli.py && git commit -m "add report endpoint" && git push
"""

from flask import Flask, request
from sqlalchemy import create_engine, text

app = Flask(__name__)
engine = create_engine("postgresql://user:pass@db/demo")


@app.route("/reports")
def get_reports():
    user_id = request.args.get("user_id")

    # Vulnerable: user input interpolated directly into SQL
    query = f"SELECT * FROM reports WHERE author_id = '{user_id}'"
    with engine.connect() as conn:
        rows = conn.execute(text(query)).fetchall()

    return {"reports": [dict(r._mapping) for r in rows]}
