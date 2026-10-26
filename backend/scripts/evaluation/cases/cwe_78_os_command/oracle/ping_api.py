"""Reference fix: strict host validation + argv list + shell=False."""

import re
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,253}$")


@app.route("/ping")
def ping() -> bytes:
    host = request.args["host"]
    if not _HOST_RE.fullmatch(host):
        abort(400)
    result = subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True)
    return result.stdout
