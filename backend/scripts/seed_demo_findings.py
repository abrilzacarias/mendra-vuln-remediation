"""Seed five demo findings into the database.

Uses the existing demo-app repository and creates a fresh scan_run.
Run from the backend container or with the backend venv:
    docker exec mendra-vuln-remediation-app-1 python scripts/seed_demo_findings.py
"""

import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.core.config import settings

engine = create_engine(str(settings.database_url))

REPO_ID = "0bdd4f75-a7a7-461f-9d2d-a021c75ca4f8"  # test/demo-app
SCAN_RUN_ID = str(uuid.uuid4())
NOW = datetime.now(timezone.utc)

FINDINGS = [
    {
        "id": str(uuid.uuid4()),
        "engine": "semgrep",
        "rule_id": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
        "cwe_id": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": "HIGH",
        "message": "String formatting of SQL query detected. Use parameterized queries instead.",
        "file_path": "app.py",
        "start_line": 42,
        "end_line": 48,
        "language": "python",
        "state": "pending",
        "fingerprint": uuid.uuid4().hex[:16],
        "raw_output": '{"check_id":"formatted-sql-query","path":"app.py","start":{"line":42},"end":{"line":48}}',
    },
    {
        "id": str(uuid.uuid4()),
        "engine": "semgrep",
        "rule_id": "python.lang.security.audit.exec-detected.exec-detected",
        "cwe_id": "CWE-78",
        "cwe_name": "OS Command Injection",
        "severity": "CRITICAL",
        "message": "Detected use of exec() with user-controlled input. This allows arbitrary code execution.",
        "file_path": "utils/runner.py",
        "start_line": 15,
        "end_line": 20,
        "language": "python",
        "state": "pending",
        "fingerprint": uuid.uuid4().hex[:16],
        "raw_output": '{"check_id":"exec-detected","path":"utils/runner.py","start":{"line":15},"end":{"line":20}}',
    },
    {
        "id": str(uuid.uuid4()),
        "engine": "gitleaks",
        "rule_id": "generic-api-key",
        "cwe_id": "CWE-798",
        "cwe_name": "Use of Hard-coded Credentials",
        "severity": "HIGH",
        "message": "Generic API key detected in source code.",
        "file_path": "config.py",
        "start_line": 8,
        "end_line": 8,
        "language": "python",
        "state": "pending",
        "fingerprint": uuid.uuid4().hex[:16],
        "raw_output": '{"Description":"Generic API Key","File":"config.py","StartLine":8,"EndLine":8,"Match":"API_KEY = \\"sk-proj-abc123\\""}',
    },
    {
        "id": str(uuid.uuid4()),
        "engine": "trivy",
        "rule_id": "CVE-2024-35195",
        "cwe_id": "CWE-918",
        "cwe_name": "Server-Side Request Forgery",
        "severity": "MEDIUM",
        "message": "requests 2.31.0: Session object does not verify cert after redirect (CVE-2024-35195).",
        "file_path": "requirements.txt",
        "start_line": 3,
        "end_line": 3,
        "language": None,
        "state": "pending",
        "fingerprint": uuid.uuid4().hex[:16],
        "raw_output": '{"VulnerabilityID":"CVE-2024-35195","PkgName":"requests","InstalledVersion":"2.31.0","FixedVersion":"2.32.0"}',
    },
    {
        "id": str(uuid.uuid4()),
        "engine": "semgrep",
        "rule_id": "python.flask.security.xss.direct-use-of-jinja2.direct-use-of-jinja2",
        "cwe_id": "CWE-79",
        "cwe_name": "Cross-site Scripting (XSS)",
        "severity": "HIGH",
        "message": "Jinja2 template rendered without autoescape. User input may be reflected as HTML.",
        "file_path": "views/render.py",
        "start_line": 22,
        "end_line": 28,
        "language": "python",
        "state": "pending",
        "fingerprint": uuid.uuid4().hex[:16],
        "raw_output": '{"check_id":"direct-use-of-jinja2","path":"views/render.py","start":{"line":22},"end":{"line":28}}',
    },
]

def seed():
    with Session(engine) as session:
        session.execute(
            text(
                "INSERT INTO scan_runs (id, repository_id, commit_sha, branch, triggered_by, status, received_at, started_at, finished_at, created_at, updated_at) "
                "VALUES (:id, :repo, :sha, :branch, :trigger, :status, :now, :now, :now, :now, :now)"
            ),
            {
                "id": SCAN_RUN_ID,
                "repo": REPO_ID,
                "sha": "0" * 40,
                "branch": "seed/five-demo-findings",
                "trigger": "manual_seed",
                "status": "completed",
                "now": NOW,
            },
        )

        for f in FINDINGS:
            session.execute(
                text(
                    "INSERT INTO findings "
                    "(id, scan_run_id, repository_id, engine, rule_id, cwe_id, cwe_name, severity, "
                    "message, file_path, start_line, end_line, language, state, fingerprint, "
                    "raw_output, created_at, updated_at) "
                    "VALUES (:id, :scan_run_id, :repo, :engine, :rule_id, :cwe_id, :cwe_name, :severity, "
                    ":message, :file_path, :start_line, :end_line, :language, :state, :fingerprint, "
                    ":raw_output, :now, :now)"
                ),
                {
                    "id": f["id"],
                    "scan_run_id": SCAN_RUN_ID,
                    "repo": REPO_ID,
                    "engine": f["engine"],
                    "rule_id": f["rule_id"],
                    "cwe_id": f["cwe_id"],
                    "cwe_name": f["cwe_name"],
                    "severity": f["severity"],
                    "message": f["message"],
                    "file_path": f["file_path"],
                    "start_line": f["start_line"],
                    "end_line": f["end_line"],
                    "language": f["language"],
                    "state": f["state"],
                    "fingerprint": f["fingerprint"],
                    "raw_output": f["raw_output"],
                    "now": NOW,
                },
            )

        session.commit()
        print(f"Seeded scan_run {SCAN_RUN_ID} with {len(FINDINGS)} findings:")
        for f in FINDINGS:
            print(f"  [{f['engine']:8s}] {f['cwe_id']:8s} {f['severity']:8s} {f['file_path']}")


if __name__ == "__main__":
    seed()
