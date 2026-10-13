"""Tests for the parallel-engines persistence and MR comment formatting."""

from unittest.mock import patch

import pytest
from sqlalchemy import StaticPool, create_engine
from sqlalchemy.orm import sessionmaker

from app.models import Base
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus
from app.worker.tasks import _format_mr_comment, _persist_all


@pytest.fixture(scope="module")
def engine():
    e = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(e)
    yield e
    Base.metadata.drop_all(e)
    e.dispose()


@pytest.fixture
def session_factory(engine):
    return sessionmaker(bind=engine)


@pytest.fixture
def seeded_scan_run(session_factory):
    s = session_factory()
    repo = Repository(name="p", url="https://x.example/parallel")
    s.add(repo)
    s.flush()
    sr = ScanRun(repository_id=repo.id, commit_sha="a" * 40, branch="main",
                 status=ScanRunStatus.running)
    s.add(sr)
    s.commit()
    yield sr.id, repo.id
    s.close()


# ── _persist_all ─────────────────────────────────────────────────────────────


def test_persist_all_writes_findings_from_all_three_engines(seeded_scan_run, session_factory):
    scan_run_id, repository_id = seeded_scan_run

    # Shape of results dict matches what _run_engines_parallel returns
    results = {
        "semgrep": [
            {
                "check_id": "python.lang.security.dangerous-exec",
                "path": "app.py",
                "start": {"line": 10},
                "end": {"line": 10},
                "extra": {
                    "severity": "ERROR",
                    "message": "exec() is dangerous",
                    "metadata": {"cwe": ["CWE-78: OS Command Injection"]},
                    "language": "python",
                },
            }
        ],
        "trivy": {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2018-18074",
                            "PkgName": "requests",
                            "InstalledVersion": "2.19.0",
                            "FixedVersion": "2.20.0",
                            "Severity": "HIGH",
                            "Title": "Auth leak",
                            "CweIDs": ["CWE-200"],
                        }
                    ],
                }
            ]
        },
        "gitleaks": [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS key",
                "File": "config.py",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
            }
        ],
    }

    # _persist_all opens its own session via get_session — patch that to use our test engine
    with patch("app.worker.tasks.get_session") as mock_gs:
        s = session_factory()
        from contextlib import contextmanager

        @contextmanager
        def _ctx():
            try:
                yield s
                s.commit()
            except Exception:
                s.rollback()
                raise

        mock_gs.side_effect = _ctx
        counts = _persist_all(scan_run_id, repository_id, results)

    assert counts == {"semgrep": 1, "trivy": 1, "gitleaks": 1}

    verify = session_factory()
    findings = verify.query(Finding).filter_by(scan_run_id=scan_run_id).all()
    assert len(findings) == 3
    engines = {f.engine for f in findings}
    assert engines == {FindingEngine.semgrep, FindingEngine.trivy, FindingEngine.gitleaks}

    trivy_f = next(f for f in findings if f.engine == FindingEngine.trivy)
    assert trivy_f.dependency_id is not None
    assert trivy_f.dependency.name == "requests"

    gitleaks_f = next(f for f in findings if f.engine == FindingEngine.gitleaks)
    assert "AKIAIOSFODNN7EXAMPLE" not in str(gitleaks_f.raw_output)


# ── _format_mr_comment ───────────────────────────────────────────────────────


def test_format_mr_comment_groups_by_engine():
    findings = [
        Finding(
            engine=FindingEngine.semgrep,
            rule_id="r1",
            severity=FindingSeverity.high,
            message="m1",
            file_path="a.py",
            start_line=1,
            end_line=1,
            cwe_id="CWE-78",
            raw_output={},
        ),
        Finding(
            engine=FindingEngine.trivy,
            rule_id="CVE-2020-1",
            severity=FindingSeverity.medium,
            message="m2",
            file_path="requirements.txt",
            start_line=0,
            end_line=0,
            raw_output={},
        ),
    ]
    text = _format_mr_comment(findings)
    assert "Mendra security scan" in text
    assert "Total findings: **2**" in text
    assert "SAST (semgrep)" in text
    assert "SCA (trivy)" in text
    assert "CWE-78" in text
    assert "CVE-2020-1" in text


def test_format_mr_comment_handles_empty():
    text = _format_mr_comment([])
    assert "Total findings: **0**" in text
