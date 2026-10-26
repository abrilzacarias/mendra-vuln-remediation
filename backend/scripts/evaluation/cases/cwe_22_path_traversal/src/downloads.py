"""Lab-report downloader — vulnerable to path traversal (CWE-22)."""

import os

from flask import Flask, request

app = Flask(__name__)
BASE_DIR = "/var/data/reports"


@app.route("/download")
def download() -> bytes:
    """Return the contents of a report file selected by the user.

    VULNERABLE: `filename` is joined onto BASE_DIR with no normalization check,
    so an attacker can supply "../../../etc/passwd" and escape the base dir.
    """
    filename = request.args["filename"]
    with open(os.path.join(BASE_DIR, filename), "rb") as fh:
        return fh.read()
