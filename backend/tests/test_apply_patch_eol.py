"""apply_patch must keep a CRLF file CRLF: the model answers with LF, and a
mixed result makes the MR show every line of the file as changed."""

from app.remediation.context import apply_patch


def test_crlf_file_stays_crlf_and_only_the_unit_changes():
    original = "import subprocess\r\n\r\n\r\ndef ping(host):\r\n    return subprocess.call(f\"ping {host}\", shell=True)\r\n"
    fixed = "def ping(host):\n    return subprocess.call([\"ping\", host])\n"

    patched = apply_patch(original, fixed, 4, 5)

    assert patched.count("\r\n") == patched.count("\n")
    assert patched.splitlines()[:3] == original.splitlines()[:3]
    assert patched.endswith('subprocess.call(["ping", host])\r\n')


def test_lf_file_is_left_lf():
    original = "def f():\n    return 1\n"
    assert "\r" not in apply_patch(original, "def f():\n    return 2\n", 1, 2)
