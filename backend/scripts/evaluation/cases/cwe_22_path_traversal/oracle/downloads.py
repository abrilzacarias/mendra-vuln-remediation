"""Reference fix: resolve the joined path and refuse anything that escapes BASE_DIR."""

import os

from flask import Flask, abort, request

app = Flask(__name__)
BASE_DIR = "/var/data/reports"


@app.route("/download")
def download() -> bytes:
    filename = request.args["filename"]
    base = os.path.realpath(BASE_DIR)
    target = os.path.realpath(os.path.join(base, filename))
    if not target.startswith(base + os.sep) and target != base:
        abort(400)
    with open(target, "rb") as fh:
        return fh.read()
