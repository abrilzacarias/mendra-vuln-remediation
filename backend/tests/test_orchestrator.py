"""
Integration test for the scan orchestrator.
Calls the scan logic directly (no Celery broker needed) against a local temp repo.
This is the primary test for the Increment 1 milestone.
"""

import shutil
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.engines.semgrep import parse_finding, run_semgrep
from app.models import Base
from app.models.finding import FindingState
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus


@pytest.fixture(scope="module")
def engine():
    from sqlalchemy import StaticPool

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
def session(engine):
    S = sessionmaker(bind=engine)
    s = S()
    yield s
    s.rollback()
    s.close()


@pytest.fixture
def vulnerable_repo(tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "vulnerable_app.py"
    shutil.copy(fixture, tmp_path / "vulnerable_app.py")
    return tmp_path


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_scan_detects_and_persists_findings(session, vulnerable_repo):
    """Milestone test: scan a vulnerable repo and confirm findings land in the DB."""

    repo = Repository(name="milestone-test", url="https://example.com/milestone")
    session.add(repo)
    session.flush()

    sr = ScanRun(
        repository_id=repo.id,
        commit_sha="0" * 40,
        branch="main",
        status=ScanRunStatus.running,
    )
    session.add(sr)
    session.flush()

    raw_findings = run_semgrep(vulnerable_repo)
    assert len(raw_findings) > 0, "Semgrep found nothing — check fixture or rule config"

    for rf in raw_findings:
        finding = parse_finding(rf, scan_run_id=sr.id, repository_id=repo.id)
        session.add(finding)

    sr.status = ScanRunStatus.completed
    session.commit()

    # Verify findings are in DB
    session.refresh(sr)
    assert sr.status == ScanRunStatus.completed
    assert len(sr.findings) > 0

    for f in sr.findings:
        assert f.state == FindingState.pending
        assert f.engine.value == "semgrep"
        assert f.file_path != ""
        assert f.start_line > 0
        assert f.raw_output is not None
