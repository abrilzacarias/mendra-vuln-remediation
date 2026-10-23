"""Tests for the dashboard, findings, patches, and metrics endpoints."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.api.auth import current_user
from app.core.database import get_db
from app.main import app
from app.models.user import User
from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
from app.models.patch import Patch, PatchState
from app.models.repository import Repository
from app.models.scan_run import ScanRun, ScanRunStatus


@pytest.fixture
def client(db):
    """TestClient that bypasses auth so we can test business logic in isolation.
    See test_auth_api.py for tests that exercise the auth dependency itself."""
    def _override_get_db():
        yield db

    def _override_current_user():
        # Create or reuse a seed user; the data endpoints don't inspect user fields,
        # they just require ANY authenticated user.
        existing = db.query(User).first()
        if existing:
            return existing
        u = User(
            gitlab_user_id=99999,
            username="testuser",
            email="test@example.com",
            name="Test User",
            gitlab_access_token="test-token",
        )
        db.add(u)
        db.commit()
        return u

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[current_user] = _override_current_user
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def seeded(db):
    """Build a tiny but realistic scan: 1 repo, 1 scan run, several findings across
    severities, and 2 patches (one published as a PR, one still proposed)."""
    repo = Repository(
        name="lumen-health/patient-api",
        url="https://gitlab.example.com/lumen/patient-api",
        gitlab_project_id=42,
    )
    db.add(repo)
    db.flush()

    now = datetime.now(timezone.utc)
    sr = ScanRun(
        repository_id=repo.id,
        commit_sha="a41f9c2" + "0" * 33,
        branch="main",
        status=ScanRunStatus.completed,
        started_at=now - timedelta(minutes=15),
        finished_at=now - timedelta(minutes=14),
    )
    db.add(sr)
    db.flush()

    # Findings across severities
    findings = [
        _make_finding(repo.id, sr.id, "CWE-89", FindingSeverity.critical, "semgrep",
                      "Inyección SQL en consulta de citas",
                      file_path="src/db/queries/appointments.ts", start=42),
        _make_finding(repo.id, sr.id, "CVE-2021-44906", FindingSeverity.critical, "trivy",
                      "Prototype pollution en minimist",
                      file_path="package.json", start=15,
                      raw={"PkgName": "minimist", "InstalledVersion": "1.2.5",
                           "FixedVersion": "1.2.6", "VulnerabilityID": "CVE-2021-44906"}),
        _make_finding(repo.id, sr.id, "CWE-79", FindingSeverity.high, "semgrep",
                      "XSS almacenado", file_path="web/Notes.tsx", start=118),
        _make_finding(repo.id, sr.id, "CWE-22", FindingSeverity.medium, "semgrep",
                      "Path traversal", file_path="src/routes/files.ts", start=64),
    ]
    for f in findings:
        db.add(f)
    db.flush()

    # Patch #1: a published PR (SCA bump), passed gates
    p1 = Patch(
        finding_id=findings[1].id,
        can_fix=True,
        cwe="CWE-89",
        explanation="Bump minimist to 1.2.6",
        fixed_code="minimist==1.2.6\n",
        change_summary="bump minimist 1.2.5 → 1.2.6",
        confidence=0.95,
        residual_risk="",
        state=PatchState.published,
        val01_compiles=True,
        gate02_rule_cleared=True,
        gate02_diff_in_scope=True,
        published_mr_iid=212,
        published_at=now - timedelta(hours=3),
        llm_model="sca_bumper",
    )
    db.add(p1)

    # Patch #2: SAST patch still in proposed state
    p2 = Patch(
        finding_id=findings[0].id,
        can_fix=True,
        cwe="CWE-89",
        explanation="Parameterize SQL",
        fixed_code="// parameterized\n",
        change_summary="fix(security): parameterize SQL",
        confidence=0.9,
        residual_risk="",
        state=PatchState.validated,
        val01_compiles=True,
        gate02_rule_cleared=True,
        gate02_diff_in_scope=True,
        llm_model="qwen2.5-coder:7b-instruct-q8_0",
    )
    db.add(p2)

    db.commit()

    return {"repo": repo, "scan_run": sr, "findings": findings, "patches": [p1, p2]}


def _make_finding(repo_id, sr_id, rule_id, severity, engine, msg,
                  file_path="src/x.py", start=1, raw=None):
    return Finding(
        scan_run_id=sr_id,
        repository_id=repo_id,
        engine=FindingEngine(engine),
        rule_id=rule_id,
        cwe_id=rule_id if rule_id.startswith("CWE-") else None,
        severity=severity,
        message=msg,
        file_path=file_path,
        start_line=start,
        end_line=start,
        language="python" if file_path.endswith(".py") else "typescript",
        state=FindingState.pending,
        raw_output=raw or {},
    )


# ── /dashboard ─────────────────────────────────────────────────────────────


def test_dashboard_returns_summary(client, seeded):
    r = client.get("/api/v1/dashboard")
    assert r.status_code == 200
    body = r.json()
    assert body["repository_name"] == "lumen-health/patient-api"
    # severity breakdown reflects seeded data
    assert body["open_findings"]["critical"] == 2
    assert body["open_findings"]["high"] == 1
    assert body["open_findings"]["medium"] == 1
    assert body["open_findings_total"] == 4
    # SAST = semgrep + gitleaks (code-level findings)
    assert body["sast_count"] == 3
    assert body["sca_count"] == 1
    # Confirm the SAST count equals the sast-categories endpoint's total
    cats = client.get("/api/v1/findings/sast-categories").json()
    assert body["sast_count"] == cats["total"]
    # one published patch → one open PR
    assert body["open_pr_count"] == 1
    assert body["pr_check_breakdown"]["ok"] == 1
    assert len(body["trend_30d"]) == 31
    assert body["last_scan"]["commit_sha"].startswith("a41f9c2")


def test_dashboard_includes_open_prs(client, seeded):
    r = client.get("/api/v1/dashboard")
    body = r.json()
    assert len(body["open_prs"]) == 1
    pr = body["open_prs"][0]
    assert pr["mr_iid"] == 212
    assert pr["check_state"] == "ok"


def test_dashboard_404_when_no_repo(client):
    r = client.get("/api/v1/dashboard")
    assert r.status_code == 404


# ── /findings ──────────────────────────────────────────────────────────────


def test_findings_list_pagination(client, seeded):
    r = client.get("/api/v1/findings?page_size=2")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 4
    assert body["page"] == 1
    assert body["page_size"] == 2
    assert len(body["items"]) == 2


def test_findings_list_filter_by_severity(client, seeded):
    r = client.get("/api/v1/findings?severity=critical")
    assert r.status_code == 200
    body = r.json()
    assert all(i["severity"] == "CRITICAL" for i in body["items"])
    assert len(body["items"]) == 2


def test_findings_list_filter_by_engine(client, seeded):
    r = client.get("/api/v1/findings?engine=SCA")
    body = r.json()
    assert len(body["items"]) == 1
    assert body["items"][0]["engine"] == "trivy"


def test_findings_list_search(client, seeded):
    r = client.get("/api/v1/findings?search=minimist")
    body = r.json()
    assert len(body["items"]) == 1
    assert body["items"][0]["pkg_name"] == "minimist"


def test_findings_list_shows_patch_state(client, seeded, db):
    r = client.get("/api/v1/findings?engine=SCA")
    body = r.json()
    sca = body["items"][0]
    assert sca["patch"]["state"] == "published"
    assert sca["patch"]["mr_iid"] == 212


# ── /findings/{id} ─────────────────────────────────────────────────────────


def test_finding_detail_includes_latest_patch(client, seeded):
    sast = seeded["findings"][0]
    r = client.get(f"/api/v1/findings/{sast.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == sast.id
    assert body["latest_patch"] is not None
    assert body["latest_patch"]["state"] == "validated"
    assert body["latest_patch"]["confidence"] == 0.9


def test_finding_detail_404(client):
    r = client.get("/api/v1/findings/nonexistent-uuid")
    assert r.status_code == 404


# ── /patches/{id} ──────────────────────────────────────────────────────────


def test_patch_detail(client, seeded):
    patch = seeded["patches"][0]
    r = client.get(f"/api/v1/patches/{patch.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["published_mr_iid"] == 212
    assert body["val01_compiles"] is True
    assert body["gate02_rule_cleared"] is True


# ── /pull-requests ─────────────────────────────────────────────────────────


def test_pull_requests_list_groups_by_mr(client, seeded):
    r = client.get("/api/v1/pull-requests")
    assert r.status_code == 200
    prs = r.json()
    assert len(prs) == 1
    pr = prs[0]
    assert pr["mr_iid"] == 212
    assert pr["state"] == "opened"
    assert pr["check_state"] == "ok"
    assert pr["fix_count"] == 1  # only one Patch in this MR
    assert "package.json" in pr["file_paths"]


def test_pull_requests_list_aggregates_batched_mr(client, seeded, db):
    """When two patches share an MR iid, the list returns ONE row with fix_count=2."""
    from app.models.patch import Patch, PatchState
    from datetime import datetime, timezone, timedelta

    # Add a second patch sharing mr_iid=212 to simulate a batched MR
    extra = Patch(
        finding_id=seeded["findings"][2].id,  # another finding
        can_fix=True, cwe="CWE-79", explanation="x", fixed_code="y",
        change_summary="bump jinja", confidence=0.95, residual_risk="",
        state=PatchState.published,
        val01_compiles=True, gate02_rule_cleared=True, gate02_diff_in_scope=True,
        published_mr_iid=212,
        published_at=datetime.now(timezone.utc) - timedelta(hours=2),
        llm_model="sca_bumper",
    )
    db.add(extra)
    db.commit()

    r = client.get("/api/v1/pull-requests")
    prs = r.json()
    pr = next(p for p in prs if p["mr_iid"] == 212)
    assert pr["fix_count"] == 2
    assert "Bump 2 dependencias vulnerables" in pr["title"]
    assert "CWE-79" in pr["cwes"]
    assert "CWE-89" in pr["cwes"]


# ── /metrics ───────────────────────────────────────────────────────────────


def test_pull_request_detail_returns_group(client, seeded, db):
    """Hitting /pull-requests/{iid} returns the aggregated detail with all fixes."""
    from app.models.patch import Patch, PatchState
    from datetime import datetime, timezone, timedelta
    extra = Patch(
        finding_id=seeded["findings"][2].id,
        can_fix=True, cwe="CWE-79", explanation="x", fixed_code="y",
        change_summary="bump jinja", confidence=0.95, residual_risk="",
        state=PatchState.published,
        val01_compiles=True, gate02_rule_cleared=True, gate02_diff_in_scope=True,
        published_mr_iid=212,
        published_at=datetime.now(timezone.utc) - timedelta(hours=2),
        llm_model="sca_bumper",
    )
    db.add(extra)
    db.commit()

    r = client.get("/api/v1/pull-requests/212")
    assert r.status_code == 200
    body = r.json()
    assert body["mr_iid"] == 212
    assert body["fix_count"] == 2
    assert len(body["fixes"]) == 2
    assert body["severity"] in ("CRITICAL", "HIGH")  # worst of the group
    assert body["check_state"] == "ok"


def test_pull_request_detail_404_for_unknown_mr(client):
    r = client.get("/api/v1/pull-requests/99999")
    assert r.status_code == 404


def test_sast_categories_groups_by_owasp(client, seeded):
    r = client.get("/api/v1/findings/sast-categories")
    assert r.status_code == 200
    body = r.json()
    # Seeded data has: CWE-89 (A03), CWE-79 (A03), CWE-22 (A01), + 1 SCA which is excluded
    keys = {c["key"] for c in body["categories"]}
    assert "A03" in keys  # SQL injection + XSS
    assert "A01" in keys  # Path traversal
    a03 = next(c for c in body["categories"] if c["key"] == "A03")
    assert a03["total"] == 2
    assert "CWE-89" in a03["cwes"]
    assert "CWE-79" in a03["cwes"]


def test_findings_filter_by_owasp_category(client, seeded):
    r = client.get("/api/v1/findings?engine=SAST&owasp_category=A03")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    cwes = {i["cwe_id"] for i in body["items"]}
    assert cwes == {"CWE-89", "CWE-79"}


def test_metrics_returns_five_kpis(client, seeded):
    r = client.get("/api/v1/metrics")
    assert r.status_code == 200
    body = r.json()
    keys = {kpi["key"] for kpi in body["kpis"]}
    # After item 5: true_positive_rate was renamed to rule_cleared_proxy_rate
    # (the implementation never actually computed precision — it measured
    # whether the originating rule stopped firing). True-positive precision
    # requires CVEfixes (Inc 6).
    assert keys == {
        "rule_cleared_proxy_rate",
        "true_negative_rate",
        "syntactic_valid",
        "functional_adequate",
        "median_detection_to_pr",
    }
    assert body["sample_size"] == 2
    # Both patches have val01_compiles=True ⇒ 100% of PROPOSED patches
    syntactic = next(k for k in body["kpis"] if k["key"] == "syntactic_valid")
    assert syntactic["value"] == 100.0
    # New: counts are reported alongside percentages
    assert syntactic["numerator"] == 2
    assert syntactic["denominator"] == 2
    # true_negative_rate is honestly reported as "not computable yet"
    tn = next(k for k in body["kpis"] if k["key"] == "true_negative_rate")
    assert tn["value"] is None
    assert "Inc 6" in (tn["note"] or "")


def test_metrics_denominator_excludes_abstentions(client, seeded, db):
    """Adding a can_fix=False abstention must NOT inflate the denominator and
    deflate the percentages — the pipeline shouldn't be penalised for findings
    it correctly declined to patch."""
    abstention = Patch(
        finding_id=seeded["findings"][2].id,
        can_fix=False,
        cwe="CWE-79",
        explanation="context too large",
        fixed_code="",
        change_summary="",
        confidence=0.0,
        residual_risk="context overflow",
        state=PatchState.discarded,
        llm_model="qwen2.5-coder:3b",
    )
    db.add(abstention)
    db.commit()

    body = client.get("/api/v1/metrics").json()
    syntactic = next(k for k in body["kpis"] if k["key"] == "syntactic_valid")
    # Still 2 proposed patches contribute; the abstention is NOT in the denominator.
    assert syntactic["denominator"] == 2, (
        f"Abstention leaked into denominator: expected 2, got {syntactic['denominator']}"
    )
    assert syntactic["value"] == 100.0


def test_metrics_excludes_unverified_compile_from_syntactic_valid(client, seeded, db):
    """RF-VAL-01: patches with val01_compiles=None (toolchain missing or
    unsupported language) must NOT be counted in `syntactic_valid` — they
    represent "not verified", not "verified pass". Previously the validator
    lied and returned True for unknown languages, inflating this KPI."""
    f = seeded["findings"][2]
    unverified = Patch(
        finding_id=f.id,
        can_fix=True,
        cwe="CWE-79",
        explanation="patched",
        fixed_code="puts 'hi'",
        change_summary="",
        confidence=0.9,
        residual_risk="",
        state=PatchState.validated,
        llm_model="qwen2.5-coder:3b",
        val01_compiles=None,  # the KEY distinction
        gate02_rule_cleared=True,
        gate02_diff_in_scope=True,
    )
    db.add(unverified)
    db.commit()

    body = client.get("/api/v1/metrics").json()
    syntactic = next(k for k in body["kpis"] if k["key"] == "syntactic_valid")
    # 2 seeded verified patches contribute; the None-valued one does NOT
    assert syntactic["denominator"] == 2, (
        f"Unverified patch leaked into denominator: {syntactic['denominator']}"
    )
    assert syntactic["numerator"] == 2
    assert syntactic["value"] == 100.0


def test_metrics_breakdown_uses_renamed_proxy_field(client, seeded):
    body = client.get("/api/v1/metrics").json()
    # Each row has rule_cleared_proxy_pct (replacing the old tp_pct name)
    for row in body["breakdown"]:
        assert "rule_cleared_proxy_pct" in row
        assert "tp_pct" not in row, "old field name should be gone"
        # tn_pct is None (requires Inc 6), not 0.0
        assert row.get("tn_pct") is None


def test_cycle_time_anchors_at_scan_run_received_at(client, seeded, db):
    """RF-MET: when scan_run.received_at is set, the cycle-time median must
    use it (webhook arrival) instead of finding.created_at (Celery pickup)."""
    import datetime as _dt
    from app.models.scan_run import ScanRun

    sr = db.query(ScanRun).first()
    now = _dt.datetime.now(_dt.timezone.utc)
    # The webhook arrived 100 seconds before the task started working.
    sr.received_at = now - _dt.timedelta(seconds=100)
    sr.started_at = now - _dt.timedelta(seconds=10)

    # Both published patches finished 1 second ago.
    for p in seeded["patches"]:
        if p.state.value == "published":
            p.published_at = now - _dt.timedelta(seconds=1)
    db.commit()

    r = client.get("/api/v1/metrics")
    body = r.json()
    median_kpi = next(k for k in body["kpis"] if k["key"] == "median_detection_to_pr")
    # With received_at anchor: ~99 s. With started_at anchor: ~9 s.
    # The anchor must be received_at, so the median should be close to 99 s.
    assert median_kpi["value"] > 50, (
        f"Expected cycle time to use received_at (~99s), got {median_kpi['value']}s — "
        "that suggests the fallback to started_at or finding.created_at is firing."
    )


def test_cycle_time_falls_back_when_received_at_is_null(client, seeded, db):
    """Legacy ScanRuns without received_at must still produce a metric via
    the started_at fallback — no NullPointerException, no crash."""
    import datetime as _dt
    from app.models.scan_run import ScanRun

    sr = db.query(ScanRun).first()
    now = _dt.datetime.now(_dt.timezone.utc)
    sr.received_at = None  # legacy row
    sr.started_at = now - _dt.timedelta(seconds=30)
    for p in seeded["patches"]:
        if p.state.value == "published":
            p.published_at = now - _dt.timedelta(seconds=1)
    db.commit()

    r = client.get("/api/v1/metrics")
    assert r.status_code == 200
    body = r.json()
    median_kpi = next(k for k in body["kpis"] if k["key"] == "median_detection_to_pr")
    # Should be around 29 s using started_at.
    assert median_kpi["value"] > 0, "Fallback to started_at must still produce a value"
