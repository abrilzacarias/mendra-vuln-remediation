"""Response shapes consumed by the Mendra web dashboard."""

from datetime import datetime

from pydantic import BaseModel


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info


class TrendPoint(BaseModel):
    date: str  # ISO-8601 date
    open_findings: int


class OpenPrSummary(BaseModel):
    patch_id: str
    mr_iid: int | None = None
    title: str
    cwe: str | None = None
    severity: str
    detected_label: str  # "hace 3 h", etc. (pre-humanized)
    check_state: str  # "ok" | "running" | "failed" | "unknown"


class ScanRunSummary(BaseModel):
    id: str
    commit_sha: str
    branch: str
    started_at: datetime
    finished_at: datetime | None = None
    status: str
    finding_count: int
    duration_label: str


class DashboardSummary(BaseModel):
    repository_id: str
    repository_name: str
    repository_url: str
    provider: str  # "GitHub" | "GitLab" | "Bitbucket" | "Git"
    health_score: int  # 0..100
    health_score_delta_30d: int
    open_findings: SeverityCounts
    open_findings_total: int
    sast_count: int
    sca_count: int
    open_pr_count: int
    pr_check_breakdown: dict[str, int]  # {"ok": n, "running": n, "failed": n}
    resolved_30d: int
    median_detection_to_pr_seconds: int | None = None
    trend_30d: list[TrendPoint]
    open_prs: list[OpenPrSummary]
    recent_runs: list[ScanRunSummary]
    last_scan: ScanRunSummary | None = None


# ── Findings list & detail ─────────────────────────────────────────────────


class FindingPatchSummary(BaseModel):
    """What the findings-list cell needs to render the 'patch status' column."""
    state: str  # "none" or a PatchState value
    mr_iid: int | None = None
    draft: bool = False
    duplicate: bool = False


class FindingListItem(BaseModel):
    id: str
    engine: str
    rule_id: str
    cwe_id: str | None = None
    cwe_name: str | None = None
    severity: str
    message: str
    file_path: str
    start_line: int
    end_line: int
    language: str | None = None
    pkg_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    created_at: datetime
    detected_label: str
    remediation_skip_reason: str | None = None
    patch: FindingPatchSummary


class FindingListResponse(BaseModel):
    items: list[FindingListItem]
    total: int
    page: int
    page_size: int


class EventLogEntry(BaseModel):
    event_type: str
    created_at: datetime
    payload: dict


class FindingDetail(FindingListItem):
    repository_id: str
    scan_run_id: str
    branch: str | None = None
    target_branch: str | None = None
    false_positive: bool = False
    code_snippet: str | None = None  # text content of the affected file, if available
    code_snippet_start: int = 1
    history: list[EventLogEntry] = []
    latest_patch: "PatchDetail | None" = None


# ── Patch detail (remediation page) ────────────────────────────────────────


class PatchDetail(BaseModel):
    id: str
    finding_id: str
    state: str
    can_fix: bool
    cwe: str
    explanation: str
    fixed_code: str
    original_unit: str | None = None
    change_summary: str
    confidence: float
    residual_risk: str
    llm_model: str
    unit_start_line: int
    unit_end_line: int

    val01_compiles: bool | None = None
    val01_tests_pass: bool | None = None
    val01_error: str | None = None
    gate02_rule_cleared: bool | None = None
    gate02_diff_in_scope: bool | None = None
    gate02_out_of_scope_paths: list | None = None
    discard_reason: str | None = None
    published_mr_iid: int | None = None
    mr_draft: bool = False
    duplicate_of_finding_id: str | None = None
    published_at: datetime | None = None
    created_at: datetime


# resolve forward reference
FindingDetail.model_rebuild()


# ── Metrics (RF-PAN-01) ────────────────────────────────────────────────────


class KpiValue(BaseModel):
    key: str
    label: str
    # None means "metric not available on this dataset" (e.g. requires human
    # verdicts from CVEfixes, which are Inc 6 territory). The frontend should
    # render this as "—" rather than 0, so reviewers don't read a missing
    # measurement as a terrible score.
    value: float | None = None
    unit: str  # "percent" | "seconds"
    # Report counts alongside percentages so Chapter VI can state "94.8% (37/39)"
    # instead of forcing the reader to trust an unqualified rate.
    numerator: int | None = None
    denominator: int | None = None
    # Optional explanation of what the metric means / which rows were counted.
    # Especially important for the renamed proxy metrics in this iteration.
    note: str | None = None


class MetricsBreakdownRow(BaseModel):
    engine: str
    # Renamed from tp_pct — see metrics.py for the full rationale: the number
    # we can compute without human verdicts is "originating rule cleared",
    # not true positives in the precision sense.
    rule_cleared_proxy_pct: float
    syntactic_pct: float
    functional_pct: float
    median_time_seconds: float
    sample_size: int = 0


class MetricsResponse(BaseModel):
    period_label: str
    kpis: list[KpiValue]
    breakdown: list[MetricsBreakdownRow]
    sample_size: int
    note: str


# ── Pull request list ──────────────────────────────────────────────────────


class SastCategory(BaseModel):
    key: str          # 'A01'..'A10', 'A00'
    tag: str          # 'A01:2021' or '—'
    label: str        # Spanish name
    total: int
    severities: SeverityCounts
    cwes: list[str]   # distinct CWE ids in this bucket for the current repo


class SastCategoriesResponse(BaseModel):
    repository_id: str | None = None
    total: int
    categories: list[SastCategory]


class PullRequestSummary(BaseModel):
    """One row per *MR*, not per patch.
    Batched SCA MRs ship many fixes in one GitLab merge request, so we aggregate
    the Patches that share a `published_mr_iid` into a single list entry."""
    mr_iid: int | None = None
    patch_id: str  # anchor patch id for linking (first in the group)
    title: str
    severity: str  # worst severity across the group
    file_paths: list[str] = []  # distinct files touched
    cwes: list[str] = []  # distinct CWE / CVE ids
    fix_count: int = 1
    created_at: datetime
    check_state: str
    state: str


class PullRequestFixItem(BaseModel):
    """A single Patch inside a PR, shown as a row in the detail view."""
    patch_id: str
    finding_id: str
    cwe: str
    severity: str
    change_summary: str
    file_path: str
    pkg_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    val01_compiles: bool | None = None
    val01_tests_pass: bool | None = None
    gate02_rule_cleared: bool | None = None
    confidence: float


class PullRequestDetail(BaseModel):
    mr_iid: int
    title: str
    severity: str
    state: str
    check_state: str
    fix_count: int
    file_paths: list[str]
    cwes: list[str]
    created_at: datetime
    published_at: datetime | None = None
    branch_hint: str | None = None  # e.g. "mendra/sca-requirements_txt-ab12cd34"
    draft: bool = False
    target_branch: str | None = None
    web_url: str | None = None
    severity_breakdown: SeverityCounts
    fixes: list[PullRequestFixItem]
