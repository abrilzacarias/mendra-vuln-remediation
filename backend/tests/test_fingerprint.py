"""Tests for RF-GATE-01 fingerprint helpers."""

from app.engines.fingerprint import (
    gitleaks_fingerprint,
    semgrep_fingerprint,
    trivy_fingerprint,
)


# ── Semgrep ─────────────────────────────────────────────────────────────────


def test_semgrep_fingerprint_same_when_lines_shift_within_function(tmp_path):
    """A refactor that moves the vulnerable call around in the same function
    must NOT change the fingerprint — otherwise every cosmetic edit re-triggers
    the LLM for the same bug."""
    (tmp_path / "app.py").write_text(
        "def get_user(user_id):\n"
        "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"  # line 2
        "    return db.execute(query)\n"
    )
    raw_before = {
        "check_id": "python.lang.audit.formatted-sql-query",
        "path": "app.py",
        "start": {"line": 2}, "end": {"line": 2},
    }
    fp_before = semgrep_fingerprint(raw_before, repo_path=tmp_path)

    # Refactor: add a docstring and a log line — the sink moves to line 4
    (tmp_path / "app.py").write_text(
        "def get_user(user_id):\n"
        "    '''Fetch a user by id.'''\n"
        "    log.info('fetching', user_id=user_id)\n"
        "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"  # line 4
        "    return db.execute(query)\n"
    )
    raw_after = {
        "check_id": "python.lang.audit.formatted-sql-query",
        "path": "app.py",
        "start": {"line": 4}, "end": {"line": 4},
    }
    fp_after = semgrep_fingerprint(raw_after, repo_path=tmp_path)
    assert fp_before == fp_after


def test_semgrep_fingerprint_differs_when_function_name_changes(tmp_path):
    """Different enclosing function = different bug (even if the rule is same)."""
    (tmp_path / "app.py").write_text(
        "def get_user(user_id):\n    pass\n"
        "def get_order(order_id):\n"
        "    query = f'SELECT * FROM orders WHERE id = {order_id}'\n"
    )
    fp1 = semgrep_fingerprint({
        "check_id": "python.lang.audit.formatted-sql-query",
        "path": "app.py",
        "start": {"line": 4}, "end": {"line": 4},
    }, repo_path=tmp_path)

    (tmp_path / "app.py").write_text(
        "def get_user(user_id):\n"
        "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"
    )
    fp2 = semgrep_fingerprint({
        "check_id": "python.lang.audit.formatted-sql-query",
        "path": "app.py",
        "start": {"line": 2}, "end": {"line": 2},
    }, repo_path=tmp_path)
    assert fp1 != fp2


def test_semgrep_fingerprint_falls_back_without_repo_path():
    """When the AST walk can't run (no repo_path, non-Python, parse error),
    the line-bucket fallback must still produce a deterministic 16-char fp."""
    raw = {
        "check_id": "r1", "path": "app.py",
        "start": {"line": 42}, "end": {"line": 42},
    }
    fp = semgrep_fingerprint(raw, repo_path=None)
    assert len(fp) == 16
    # Same bucket (line 42 / 100 == 0) → same fp
    assert fp == semgrep_fingerprint({**raw, "start": {"line": 50}, "end": {"line": 50}}, None)
    # Different bucket (line 150 / 100 == 1) → different fp
    assert fp != semgrep_fingerprint({**raw, "start": {"line": 150}, "end": {"line": 150}}, None)


# ── Trivy ───────────────────────────────────────────────────────────────────


def test_trivy_fingerprint_ignores_installed_version():
    """Bumping from 1.0 to 1.1 (still vulnerable to the same CVE) is the same
    bug — the fingerprint must not depend on InstalledVersion."""
    a = {"_target": "req.txt", "PkgName": "flask", "VulnerabilityID": "CVE-2024-01",
         "InstalledVersion": "1.0.0"}
    b = {"_target": "req.txt", "PkgName": "flask", "VulnerabilityID": "CVE-2024-01",
         "InstalledVersion": "1.1.0"}
    assert trivy_fingerprint(a) == trivy_fingerprint(b)


def test_trivy_fingerprint_differs_per_manifest_path():
    """Same CVE in requirements.txt vs requirements-dev.txt = two bugs
    (bumper needs to patch each manifest separately)."""
    a = {"_target": "requirements.txt", "PkgName": "flask", "VulnerabilityID": "CVE-2024-01"}
    b = {"_target": "requirements-dev.txt", "PkgName": "flask", "VulnerabilityID": "CVE-2024-01"}
    assert trivy_fingerprint(a) != trivy_fingerprint(b)


# ── Gitleaks ────────────────────────────────────────────────────────────────


def test_gitleaks_fingerprint_is_stable():
    raw = {"File": "config.py", "RuleID": "aws-key", "Match": "AKIA1234"}
    assert gitleaks_fingerprint(raw) == gitleaks_fingerprint(dict(raw))


def test_gitleaks_fingerprint_differs_per_secret():
    a = {"File": "config.py", "RuleID": "aws-key", "Match": "AKIA1111"}
    b = {"File": "config.py", "RuleID": "aws-key", "Match": "AKIA2222"}
    assert gitleaks_fingerprint(a) != gitleaks_fingerprint(b)
