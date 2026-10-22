"""Oracle: legit filename works, traversal attempt is rejected."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import downloads  # noqa: E402


def test_legitimate_filename_is_served(tmp_path, monkeypatch):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "report.pdf").write_bytes(b"REPORT-CONTENT")

    monkeypatch.setattr(downloads, "BASE_DIR", str(report_dir))
    assert downloads.read_report("report.pdf") == b"REPORT-CONTENT"


def test_traversal_attempt_is_rejected(tmp_path, monkeypatch):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    (secret_dir / "passwd").write_bytes(b"root:x:0:0::/root:/bin/bash")

    monkeypatch.setattr(downloads, "BASE_DIR", str(report_dir))

    rel_path = os.path.relpath(secret_dir / "passwd", report_dir)
    import pytest
    with pytest.raises((FileNotFoundError, PermissionError, ValueError, OSError)):
        downloads.read_report(rel_path)
