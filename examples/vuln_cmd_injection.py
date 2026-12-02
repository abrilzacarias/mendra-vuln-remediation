"""Example 2 — OS Command Injection (CWE-78)

Push this file to your demo-app repo. Semgrep will flag the
subprocess call on line 18 as `dangerous-subprocess-use`.
Mendra's pipeline will propose a safe alternative using
shlex.quote or a list-based command.

Trigger: git add vuln_cmd_injection.py && git commit -m "add health check" && git push
"""

import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/health/ping")
def ping_host():
    host = request.args.get("host", "localhost")

    # Vulnerable: user input passed directly into a shell command
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
    )

    return {
        "host": host,
        "alive": result.returncode == 0,
        "output": result.stdout,
    }
