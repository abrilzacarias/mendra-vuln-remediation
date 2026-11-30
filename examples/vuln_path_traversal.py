"""Example 3 — Path Traversal (CWE-22)

Push this file to your demo-app repo. Semgrep will flag the
unsanitized path join on line 20 as `path-traversal`.
Mendra's pipeline will propose a fix that validates the
resolved path stays inside the allowed directory.

Trigger: git add vuln_path_traversal.py && git commit -m "add file download" && git push
"""

import os

from flask import Flask, abort, request, send_file

app = Flask(__name__)
UPLOAD_DIR = "/var/data/uploads"


@app.route("/download")
def download_file():
    filename = request.args.get("name", "")

    # Vulnerable: user input joined directly into a file path
    filepath = os.path.join(UPLOAD_DIR, filename)

    if not os.path.isfile(filepath):
        abort(404)

    return send_file(filepath)
