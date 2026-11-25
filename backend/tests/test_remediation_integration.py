"""Integration test for the orchestrator's remediation step (RF-LLM-01 wired in).

Uses a real SQLite DB and the real GATE-01 / context extraction code, but mocks
the LLM call to return canned responses — no Ollama needed.
"""

from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import StaticPool, create_engine
from sqlalchemy.orm import sessionmaker

from app.models import Base
from app.models.finding import Finding, FindingEngine, FindingSeverity
from app.models.patch import Patch, PatchState
from app.models.repository import Configuration, Repository
from app.models.scan_run import ScanRun, ScanRunStatus
from app.remediation.llm import Patch as PatchDTO
from app.worker.tasks import _remediate_findings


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
def seeded(session_factory, tmp_path, engine):
    """Create: repo, config, scan_run, 2 findings (one Python SAST, one Trivy SCA).
    Writes the matching source files to tmp_path so context extraction works."""
    # Clean tables before each test to avoid UNIQUE collisions on reused URL
    with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())

    s = session_factory()
    repo = Repository(name="x", url="https://x.example/remed")
    s.add(repo)
    s.flush()
    cfg = Configuration(
        repository_id=repo.id, severity_threshold="LOW",
        exclusion_paths=[], excluded_rules=[],
    )
    s.add(cfg)
    sr = ScanRun(
        repository_id=repo.id, commit_sha="a" * 40, branch="main",
        status=ScanRunStatus.running,
    )
    s.add(sr)
    s.flush()

    # SAST finding
    (tmp_path / "vuln.py").write_text(
        "import os\n"
        "\n"
        "def vulnerable(user_input):\n"
        "    os.system(user_input)\n"
    )
    sast = Finding(
        scan_run_id=sr.id, repository_id=repo.id,
        engine=FindingEngine.semgrep, rule_id="python.exec",
        cwe_id="CWE-78", severity=FindingSeverity.high,
        message="OS command injection",
        file_path="vuln.py", start_line=4, end_line=4,
        language="python", raw_output={},
    )
    s.add(sast)

    # SCA finding
    (tmp_path / "requirements.txt").write_text("Flask==0.12.2\n")
    sca = Finding(
        scan_run_id=sr.id, repository_id=repo.id,
        engine=FindingEngine.trivy, rule_id="CVE-2018-1000656",
        cwe_id="CWE-20", severity=FindingSeverity.high,
        message="Flask DoS",
        file_path="requirements.txt", start_line=1, end_line=1,
        language="pip",
        raw_output={
            "PkgName": "Flask", "InstalledVersion": "0.12.2",
            "FixedVersion": "0.12.3", "VulnerabilityID": "CVE-2018-1000656",
        },
    )
    s.add(sca)
    s.commit()

    yield {"scan_run_id": sr.id, "repository_id": repo.id, "repo_path": str(tmp_path)}
    s.close()


# ── test ──────────────────────────────────────────────────────────────────────


def _canned_patch(can_fix=True, cwe="CWE-78", confidence=0.8):
    return PatchDTO(
        can_fix=can_fix, cwe=cwe,
        explanation="switched to parameterized call",
        fixed_code="def vulnerable(user_input):\n    subprocess.run([user_input], shell=False)\n",
        change_summary="use subprocess with shell=False",
        confidence=confidence,
        residual_risk="",
    )


def test_remediation_persists_patches_for_both_findings(seeded, session_factory):
    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:

        s = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s
                s.commit()
            except Exception:
                s.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()

        counts = _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    assert counts == {"proposed": 2, "discarded": 0}

    verify = session_factory()
    patches = verify.query(Patch).all()
    assert len(patches) == 2
    # SAST patch (LLM) and SCA patch (bumper) have different confidences — verify both paths ran
    confidences = sorted(p.confidence for p in patches)
    assert confidences == [0.8, 0.95]  # 0.8 = canned LLM; 0.95 = sca_bumper
    for p in patches:
        assert p.state == PatchState.proposed
        assert p.can_fix is True


def test_remediation_marks_abstention_as_discarded(seeded, session_factory):
    """LLM abstains on SAST; sca_bumper abstains on SCA because we strip FixedVersion."""
    # Mutate the SCA finding: remove FixedVersion so the bumper abstains
    sess = session_factory()
    for f in sess.query(Finding).filter_by(engine=FindingEngine.trivy):
        raw = dict(f.raw_output)
        raw.pop("FixedVersion", None)
        f.raw_output = raw
    sess.commit()
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:

        s = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s
                s.commit()
            except Exception:
                s.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch(can_fix=False)

        counts = _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    assert counts == {"proposed": 0, "discarded": 2}

    verify = session_factory()
    patches = verify.query(Patch).all()
    assert all(p.state == PatchState.discarded for p in patches)
    assert all(p.can_fix is False for p in patches)


def test_remediation_discards_when_context_file_missing(seeded, session_factory):
    """If the source file was deleted between scan and remediation, we discard with a log."""
    missing_repo_path = "/tmp/nonexistent_mendra_test"
    Path(missing_repo_path).mkdir(exist_ok=True)

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:

        s = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s
                s.commit()
            except Exception:
                s.rollback()
                raise

        mock_gs.side_effect = _ctx

        counts = _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=missing_repo_path,
        )

    # Both findings had their files missing → discarded without calling LLM
    assert counts["discarded"] >= 2
    assert mock_llm.call_count == 0


def test_history_only_findings_skip_llm_and_record_rotation(seeded, session_factory, tmp_path):
    """A Gitleaks finding flagged history_only=True must NOT reach the LLM.
    The orchestrator records a non-remediable Patch with a rotation message."""
    s = session_factory()
    repo_id = seeded["repository_id"]
    sr_id = seeded["scan_run_id"]
    gl = Finding(
        scan_run_id=sr_id, repository_id=repo_id,
        engine=FindingEngine.gitleaks, rule_id="stripe-access-token",
        cwe_id="CWE-798", severity=FindingSeverity.high,
        message="Historical Stripe token",
        file_path="config.py", start_line=1, end_line=1,
        language=None, raw_output={}, history_only=True,
    )
    s.add(gl)
    s.commit()
    gl_id = gl.id

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:

        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        # Return a real Patch DTO (not a MagicMock) so the OTHER findings in
        # `seeded` (SAST, SCA) persist cleanly. We only care here that the
        # history-only finding never enters the LLM path.
        mock_llm.return_value = _canned_patch(can_fix=False, cwe="CWE-798")
        _remediate_findings(
            scan_run_id=sr_id, repository_id=repo_id,
            repo_path=str(tmp_path),
        )

    # The LLM was never called for the history-only finding
    for call in mock_llm.call_args_list:
        called_finding = call.args[0] if call.args else call.kwargs.get("finding")
        assert called_finding is None or called_finding.id != gl_id, (
            "The LLM must not be invoked for a history-only secret finding"
        )

    verify = session_factory()
    patches = verify.query(Patch).filter_by(finding_id=gl_id).all()
    assert len(patches) == 1
    p = patches[0]
    assert p.can_fix is False
    assert p.state == PatchState.discarded
    assert "rotate" in (p.residual_risk or "").lower(), p.residual_risk


def test_fingerprint_gate_skips_duplicate_llm_calls(seeded, session_factory, tmp_path):
    """RF-GATE-01: when a finding carries a fingerprint that already has an
    active patch (needs_review / validated / published), the LLM must NOT be
    invoked again — the orchestrator creates a marker Patch pointing at the
    canonical one and the Finding is referred_to_review."""
    s = session_factory()
    repo_id = seeded["repository_id"]
    sr_id = seeded["scan_run_id"]

    # Seed: an existing active Patch with a known fingerprint. Attach it to
    # one of the seeded findings so the DB-level join is valid.
    existing_finding = s.query(Finding).filter_by(repository_id=repo_id).first()
    existing_finding.fingerprint = "feeddeadbeef0000"
    canonical_patch = Patch(
        finding_id=existing_finding.id,
        can_fix=True, cwe="CWE-78",
        explanation="existing patch", fixed_code="pass",
        change_summary="x", confidence=0.9, residual_risk="",
        state=PatchState.needs_review,
        finding_fingerprint="feeddeadbeef0000",
    )
    s.add(canonical_patch)
    s.flush()
    canonical_id = canonical_patch.id

    # Add a NEW finding (new scan_run_id simulated by same sr for brevity)
    # that shares the fingerprint — this is the one that must be suppressed.
    (tmp_path / "dup.py").write_text(
        "def vulnerable(user_input):\n    os.system(user_input)\n"
    )
    dup = Finding(
        scan_run_id=sr_id, repository_id=repo_id,
        engine=FindingEngine.semgrep, rule_id="python.exec",
        cwe_id="CWE-78", severity=FindingSeverity.high,
        message="OS command injection (duplicate)",
        file_path="dup.py", start_line=2, end_line=2,
        language="python", raw_output={},
        fingerprint="feeddeadbeef0000",
    )
    s.add(dup)
    s.commit()
    dup_id = dup.id

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:

        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()
        _remediate_findings(
            scan_run_id=sr_id, repository_id=repo_id, repo_path=str(tmp_path),
        )

    # LLM was NOT called with the duplicate finding
    for call in mock_llm.call_args_list:
        called = call.args[0] if call.args else call.kwargs.get("finding")
        assert called is None or called.id != dup_id, \
            "LLM must be skipped for findings whose fingerprint matches an active patch"

    verify = session_factory()
    dup_patches = verify.query(Patch).filter_by(finding_id=dup_id).all()
    assert len(dup_patches) == 1
    marker = dup_patches[0]
    assert marker.state == PatchState.discarded
    assert marker.superseded_by_patch_id == canonical_id
    assert marker.can_fix is False

    # Finding leaves the open states so lists and counts show the bug once,
    # under the canonical patch, instead of as a fresh pending bug.
    from app.models.finding import FindingState
    dup_reloaded = verify.get(Finding, dup_id)
    assert dup_reloaded.state == FindingState.duplicate


# ── RF-LLM-01 output_language wiring ────────────────────────────────────────


def test_configuration_output_language_is_forwarded_to_llm(seeded, session_factory):
    """RF-LLM-01: the per-repo Configuration.output_language must reach
    propose_patch so the model's `explanation` field comes back in that
    language. Previously the parameter existed and the user_template already
    interpolated it, but the worker always used the default (english)."""
    sess = session_factory()
    cfg = sess.query(Configuration).first()
    cfg.output_language = "spanish"
    sess.commit()
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()

        _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    # propose_patch is called for the SAST finding only (SCA goes via bumper).
    assert mock_llm.call_count == 1
    assert mock_llm.call_args.kwargs.get("output_language") == "spanish", (
        f"output_language was {mock_llm.call_args.kwargs.get('output_language')!r} "
        f"instead of 'spanish'"
    )


def test_configuration_few_shot_count_is_forwarded_to_llm(seeded, session_factory):
    """Chapter VI tier-1 variable: a repo-level `few_shot_count` must reach
    propose_patch as a `few_shot_examples` string of that many examples."""
    from app.remediation.few_shot import few_shot_block
    sess = session_factory()
    cfg = sess.query(Configuration).first()
    cfg.few_shot_count = 3
    sess.commit()
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()
        _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    kwargs = mock_llm.call_args.kwargs
    assert kwargs.get("few_shot_examples") == few_shot_block(3)
    # The block for n=3 differs from n=1 (we assert a lower bound on separator count)
    assert kwargs["few_shot_examples"].count("---") >= 2


def test_configuration_model_override_is_forwarded_to_llm(seeded, session_factory):
    """Chapter VI tier-1 variable: a repo-level `model_override` picks a
    specific Ollama model for that repo's inference."""
    sess = session_factory()
    cfg = sess.query(Configuration).first()
    cfg.model_override = "qwen2.5-coder:14b"
    sess.commit()
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()
        _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    assert mock_llm.call_args.kwargs.get("model") == "qwen2.5-coder:14b"


def test_null_model_override_falls_back_to_global_default(seeded, session_factory):
    """`model_override=None` must forward `model=None` so propose_patch picks
    the global setting. Previously-set rows migrate as NULL."""
    sess = session_factory()
    cfg = sess.query(Configuration).first()
    cfg.model_override = None
    sess.commit()
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()
        _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    # None = use global settings.llm_model (propose_patch handles the fallback)
    assert mock_llm.call_args.kwargs.get("model") is None


def test_output_language_defaults_to_english_without_config(session_factory, tmp_path, engine):
    """A fresh repo without a Configuration row still has a language — english."""
    # Rebuild from scratch (no Configuration this time)
    with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())

    s = session_factory()
    repo = Repository(name="y", url="https://y.example/noconfig")
    s.add(repo)
    s.flush()
    sr = ScanRun(
        repository_id=repo.id, commit_sha="b" * 40, branch="main",
        status=ScanRunStatus.running,
    )
    s.add(sr)
    s.flush()
    (tmp_path / "v.py").write_text("def f(x):\n    exec(x)\n")
    f = Finding(
        scan_run_id=sr.id, repository_id=repo.id,
        engine=FindingEngine.semgrep, rule_id="python.exec",
        cwe_id="CWE-94", severity=FindingSeverity.high,
        message="eval of user input",
        file_path="v.py", start_line=2, end_line=2,
        language="python", raw_output={},
    )
    s.add(f)
    s.commit()
    repo_id, sr_id = repo.id, sr.id
    s.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s2 = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s2
                s2.commit()
            except Exception:
                s2.rollback()
                raise

        mock_gs.side_effect = _ctx
        mock_llm.return_value = _canned_patch()
        _remediate_findings(
            scan_run_id=sr_id, repository_id=repo_id, repo_path=str(tmp_path),
        )

    assert mock_llm.call_args.kwargs.get("output_language") == "english"


def test_remediation_suppresses_findings_ruled_false_positive(seeded, session_factory):
    """RF-GATE-01: once a reviewer marks a fingerprint as a false positive, the
    same code in a later scan never reaches the LLM and inherits the verdict."""
    from datetime import datetime, timezone

    from app.models.finding import FindingState

    sess = session_factory()
    sast = sess.query(Finding).filter_by(engine=FindingEngine.semgrep).one()
    sast.fingerprint = "fp-ruled-out"
    earlier_run = ScanRun(repository_id=seeded["repository_id"], commit_sha="b" * 40, branch="main",
                          status=ScanRunStatus.completed, started_at=datetime.now(timezone.utc))
    sess.add(earlier_run)
    sess.flush()
    sess.add(Finding(
        scan_run_id=earlier_run.id, repository_id=seeded["repository_id"],
        engine=FindingEngine.semgrep, rule_id=sast.rule_id, severity=sast.severity,
        message=sast.message, file_path=sast.file_path, start_line=sast.start_line,
        end_line=sast.end_line, raw_output={}, fingerprint="fp-ruled-out",
        state=FindingState.false_positive,
    ))
    sess.commit()
    sast_id = sast.id
    sess.close()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        s = session_factory()

        @contextmanager
        def _ctx():
            try:
                yield s
                s.commit()
            except Exception:
                s.rollback()
                raise

        mock_gs.side_effect = _ctx
        _remediate_findings(
            scan_run_id=seeded["scan_run_id"],
            repository_id=seeded["repository_id"],
            repo_path=seeded["repo_path"],
        )

    mock_llm.assert_not_called()
    verify = session_factory()
    assert verify.get(Finding, sast_id).state == FindingState.false_positive
    assert verify.query(Patch).filter_by(finding_id=sast_id).count() == 0


# ── Part-2 telemetry and RF-LLM-01 project context ─────────────────────────────


def _session_ctx(s):
    @contextmanager
    def _ctx():
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
    return _ctx


def _events(session_factory, event_type):
    from app.models.event_log import EventLog
    return [e.payload for e in session_factory().query(EventLog).filter_by(event_type=event_type)]


def test_llm_invocation_event_carries_run_id_and_unit_kind(seeded, session_factory):
    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        mock_gs.side_effect = _session_ctx(session_factory())
        mock_llm.return_value = _canned_patch()
        _remediate_findings(seeded["scan_run_id"], seeded["repository_id"], seeded["repo_path"])

    kwargs = mock_llm.call_args.kwargs
    assert kwargs["run_id"] == seeded["scan_run_id"]
    assert kwargs["project_context"] == ""
    [event] = _events(session_factory, "llm_invocation")
    assert event["unit_kind"] == "ast"
    assert event["project_context"] == {"enabled": False}


def test_project_context_is_built_and_forwarded_when_enabled(seeded, session_factory):
    Path(seeded["repo_path"], "tasks_util.py").write_text(
        "import subprocess\n\n\ndef ping(host):\n    return subprocess.run(['ping', host], check=True)\n"
    )
    s = session_factory()
    cfg = s.query(Configuration).one()
    cfg.project_context, cfg.project_context_budget = True, 512
    s.commit()

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        mock_gs.side_effect = _session_ctx(session_factory())
        mock_llm.return_value = _canned_patch()
        _remediate_findings(seeded["scan_run_id"], seeded["repository_id"], seeded["repo_path"])

    assert "subprocess.run(['ping', host], check=True)" in mock_llm.call_args.kwargs["project_context"]
    [event] = _events(session_factory, "llm_invocation")
    assert event["project_context"]["enabled"] is True
    assert event["project_context"]["extractors"]["call_sites"]["status"] == "ok"


def test_too_large_unit_records_tokens_needed_without_changing_the_discard(seeded, session_factory):
    from app.remediation.context import ContextTooLarge, TargetUnit

    big = TargetUnit(text="def f():\n" + "    x = 1\n" * 500, start_line=1, end_line=501, kind="ast")
    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm, \
         patch("app.worker.tasks.extract_target_unit",
               side_effect=ContextTooLarge("Target unit has 501 lines", unit=big)):
        mock_gs.side_effect = _session_ctx(session_factory())
        _remediate_findings(seeded["scan_run_id"], seeded["repository_id"], seeded["repo_path"])

    assert mock_llm.call_count == 0
    [event] = [e for e in _events(session_factory, "patch_discarded") if "discard_cause" in e]
    assert event["reason"] == "context: Target unit has 501 lines"
    assert event["discard_cause"] == "exceeds_window"
    assert event["tokens_needed"] > event["prompt_blocks"]["target_unit"] > 0
    assert event["unit_lines"] == 501


def test_missing_file_is_recorded_as_not_extractable(seeded, session_factory, tmp_path):
    empty = tmp_path / "empty_checkout"
    empty.mkdir()
    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch"):
        mock_gs.side_effect = _session_ctx(session_factory())
        _remediate_findings(seeded["scan_run_id"], seeded["repository_id"], str(empty))

    causes = {e.get("discard_cause") for e in _events(session_factory, "patch_discarded")}
    assert "unit_not_extractable" in causes


def test_test_suite_telemetry_never_changes_the_decision(seeded, session_factory, monkeypatch):
    from app.core.config import settings
    from app.remediation.regression import RegressionResult
    from app.remediation.validator import ValidationResult
    from app.worker.tasks import _validate_and_decide

    with patch("app.worker.tasks.get_session") as mock_gs, \
         patch("app.worker.tasks.propose_patch") as mock_llm:
        mock_gs.side_effect = _session_ctx(session_factory())
        mock_llm.return_value = _canned_patch(confidence=0.9)
        _remediate_findings(seeded["scan_run_id"], seeded["repository_id"], seeded["repo_path"])

    def run_once(suite_on: bool) -> dict[str, PatchState]:
        s = session_factory()
        for p in s.query(Patch).all():
            p.state = PatchState.proposed
        s.commit()
        monkeypatch.setattr(settings, "telemetry_test_suite", suite_on)
        with patch("app.worker.tasks.get_session") as mock_gs, \
             patch("app.worker.tasks.validate_patch",
                   return_value=ValidationResult(compiles=True, tests_pass=None)), \
             patch("app.worker.tasks.check_regression",
                   return_value=RegressionResult(rule_cleared=True, diff_in_scope=True)), \
             patch("app.worker.tasks.run_project_tests",
                   return_value={"status": "failed", "exit_code": 1}) as suite:
            mock_gs.side_effect = _session_ctx(session_factory())
            _validate_and_decide(seeded["scan_run_id"], seeded["repo_path"])
        assert suite.called is suite_on
        return {p.id: p.state for p in session_factory().query(Patch).all()}

    assert run_once(False) == run_once(True)
    results = _events(session_factory, "test_suite_result")
    assert len(results) == 2 and all(r["status"] == "failed" for r in results)
    assert all(r["baseline_status"] == "failed" and r["run_id"] == seeded["scan_run_id"] for r in results)
    assert len(_events(session_factory, "test_suite_baseline")) == 1


def test_run_project_tests_patched_and_baseline(tmp_path):
    from app.remediation.validator import run_project_tests

    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (tmp_path / "test_calc.py").write_text("from calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n")
    finding = Finding(
        engine=FindingEngine.semgrep, rule_id="r", severity=FindingSeverity.high, message="m",
        file_path="calc.py", start_line=1, end_line=2, language="python", raw_output={},
    )
    baseline = run_project_tests(tmp_path)
    broken = run_project_tests(tmp_path, finding, "def add(a, b):\n    return a - b\n", 1, 2)

    assert baseline["status"] == "passed" and baseline["counts"] == {"passed": 1}
    assert broken["status"] == "failed" and broken["counts"] == {"failed": 1}
    assert (tmp_path / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
