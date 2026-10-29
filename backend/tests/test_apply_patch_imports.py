"""Imports the model writes above the fixed function must not leave
out-of-scope hunks behind: GATE-02 would discard an otherwise correct fix."""

from app.remediation.context import apply_patch
from app.remediation.regression import _diff_in_scope


def test_new_stdlib_import_leaves_no_stray_blank_line():
    original = (
        "from flask import Flask\n"
        "\n"
        "app = Flask(__name__)\n"
        "\n"
        "\n"
        "def run():\n"
        "    app.run(debug=True)\n"
    )
    fixed = (
        "import os\n"
        "\n"
        "def run():\n"
        '    app.run(debug=os.getenv("FLASK_DEBUG") == "1")\n'
    )

    patched = apply_patch(original, fixed, 6, 7)

    assert patched.splitlines()[:2] == ["from flask import Flask", "import os"]
    assert "\n\n\ndef run():" in patched
    in_scope, oos = _diff_in_scope(original, patched, 6, 7, language="python")
    assert in_scope, oos


def test_imports_already_in_file_are_dropped():
    original = (
        "import ssl\n"
        "import urllib.request\n"
        "\n"
        "\n"
        "def fetch(url):\n"
        "    ctx = ssl._create_unverified_context()\n"
        "    return urllib.request.urlopen(url, context=ctx).read()\n"
    )
    fixed = (
        "import ssl\n"
        "import urllib.request\n"
        "\n"
        "def fetch(url):\n"
        "    ctx = ssl.create_default_context()\n"
        "    return urllib.request.urlopen(url, context=ctx).read()\n"
    )

    patched = apply_patch(original, fixed, 5, 7)

    assert patched == original.replace("ssl._create_unverified_context()", "ssl.create_default_context()")
    in_scope, oos = _diff_in_scope(original, patched, 5, 7, language="python")
    assert in_scope, oos


def test_new_third_party_import_still_lands_out_of_scope():
    original = "import os\n\n\ndef load(s):\n    return eval(s)\n"
    fixed = "import yaml\n\ndef load(s):\n    return yaml.safe_load(s)\n"

    patched = apply_patch(original, fixed, 4, 5)

    in_scope, _ = _diff_in_scope(original, patched, 4, 5, language="python")
    assert not in_scope
