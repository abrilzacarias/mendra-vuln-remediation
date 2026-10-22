"""Lab-report downloader — vulnerable to path traversal (CWE-22)."""

import os


BASE_DIR = "/var/data/reports"


def read_report(filename: str) -> bytes:
    """Return the contents of a report file selected by the user.

    VULNERABLE: `filename` is joined onto BASE_DIR with no normalization check,
    so an attacker can supply "../../../etc/passwd" and escape the base dir.
    """
    path = os.path.join(BASE_DIR, filename)
    with open(path, "rb") as fh:
        return fh.read()
