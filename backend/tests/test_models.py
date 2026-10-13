"""
Tests for SQLAlchemy models and the persistence layer.
Uses SQLite in-memory via the session-scoped db_engine fixture in conftest.py.
"""

import pytest
from datetime import datetime, timezone

from app.models.event_log import EventLog
from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
from app.models.repository import Configuration, Repository
from app.models.scan_run import ScanRun, ScanRunStatus


def _make_repo(db, name="test-repo", url="https://gitlab.example.com/org/repo") -> Repository:
    repo = Repository(name=name, url=url)
    db.add(repo)
    db.flush()
    return repo


def _make_scan_run(db, repo: Repository) -> ScanRun:
    sr = ScanRun(
        repository_id=repo.id,
        commit_sha="abc123def456abc123def456abc123def456abc1",
        branch="main",
    )
    db.add(sr)
    db.flush()
    return sr


# ── Repository ───────────────────────────────────────────────────────────────


def test_create_repository(db):
    repo = _make_repo(db)
    db.commit()
    fetched = db.get(Repository, repo.id)
    assert fetched is not None
    assert fetched.name == "test-repo"
    assert fetched.active is True


def test_repository_url_unique(db):
    import sqlalchemy.exc

    _make_repo(db, url="https://gitlab.example.com/org/unique-repo")
    db.commit()
    with pytest.raises(Exception):  # IntegrityError or similar
        _make_repo(db, url="https://gitlab.example.com/org/unique-repo")
        db.commit()


def test_repository_has_timestamps(db):
    repo = _make_repo(db)
    db.commit()
    assert isinstance(repo.created_at, datetime)
    assert isinstance(repo.updated_at, datetime)


def test_configuration_linked_to_repository(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/cfg-repo")
    cfg = Configuration(
        repository_id=repo.id,
        severity_threshold="HIGH",
        confidence_threshold=0.8,
        output_language="spanish",
    )
    db.add(cfg)
    db.commit()
    db.refresh(repo)
    assert repo.configuration is not None
    assert repo.configuration.severity_threshold == "HIGH"


# ── ScanRun ──────────────────────────────────────────────────────────────────


def test_create_scan_run(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/scan-repo")
    db.commit()
    sr = _make_scan_run(db, repo)
    db.commit()
    fetched = db.get(ScanRun, sr.id)
    assert fetched.status == ScanRunStatus.running
    assert fetched.commit_sha == "abc123def456abc123def456abc123def456abc1"


def test_scan_run_status_transition(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/status-repo")
    db.commit()
    sr = _make_scan_run(db, repo)
    sr.status = ScanRunStatus.completed
    sr.finished_at = datetime.now(timezone.utc)
    db.commit()
    fetched = db.get(ScanRun, sr.id)
    assert fetched.status == ScanRunStatus.completed
    assert fetched.finished_at is not None


# ── Finding ──────────────────────────────────────────────────────────────────


def test_create_finding(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/finding-repo")
    db.commit()
    sr = _make_scan_run(db, repo)
    db.commit()

    finding = Finding(
        scan_run_id=sr.id,
        repository_id=repo.id,
        engine=FindingEngine.semgrep,
        rule_id="python.lang.security.audit.dangerous-os-exec",
        cwe_id="CWE-78",
        cwe_name="OS Command Injection",
        severity=FindingSeverity.high,
        message="Use of os.system() is dangerous.",
        file_path="app/utils.py",
        start_line=42,
        end_line=42,
        language="python",
        raw_output={"check_id": "python.lang.security.audit.dangerous-os-exec"},
    )
    db.add(finding)
    db.commit()

    fetched = db.get(Finding, finding.id)
    assert fetched.state == FindingState.pending
    assert fetched.engine == FindingEngine.semgrep
    assert fetched.cwe_id == "CWE-78"


def test_finding_state_transition(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/state-repo")
    db.commit()
    sr = _make_scan_run(db, repo)
    db.commit()
    finding = Finding(
        scan_run_id=sr.id,
        repository_id=repo.id,
        engine=FindingEngine.semgrep,
        rule_id="test-rule",
        severity=FindingSeverity.medium,
        message="test",
        file_path="test.py",
        start_line=1,
        end_line=1,
        raw_output={},
    )
    db.add(finding)
    db.flush()
    finding.state = FindingState.published
    db.commit()
    assert db.get(Finding, finding.id).state == FindingState.published


# ── EventLog ─────────────────────────────────────────────────────────────────


def test_event_log_records_telemetry(db):
    repo = _make_repo(db, url="https://gitlab.example.com/org/log-repo")
    db.commit()
    event = EventLog(
        entity_type="repository",
        entity_id=repo.id,
        event_type="scan_started",
        payload={"commit_sha": "abc123"},
    )
    db.add(event)
    db.commit()
    fetched = db.get(EventLog, event.id)
    assert fetched.event_type == "scan_started"
    assert fetched.payload["commit_sha"] == "abc123"
    assert isinstance(fetched.created_at, datetime)


