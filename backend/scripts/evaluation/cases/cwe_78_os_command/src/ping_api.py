"""Diagnostics endpoint — vulnerable to OS command injection (CWE-78)."""

import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping() -> bytes:
    """Ping a host and return the raw output.

    VULNERABLE: `host` is interpolated into a shell string with shell=True,
    so an attacker can supply "example.com; rm -rf /" and run arbitrary
    commands as the service user.
    """
    host = request.args["host"]
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return result.stdout
