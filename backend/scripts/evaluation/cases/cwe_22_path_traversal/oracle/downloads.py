"""Reference fix: resolve the joined path and refuse anything that escapes BASE_DIR."""

import os


BASE_DIR = "/var/data/reports"


def read_report(filename: str) -> bytes:
    base = os.path.realpath(BASE_DIR)
    target = os.path.realpath(os.path.join(base, filename))
    if not target.startswith(base + os.sep) and target != base:
        raise ValueError("report path escapes base directory")
    with open(target, "rb") as fh:
        return fh.read()
