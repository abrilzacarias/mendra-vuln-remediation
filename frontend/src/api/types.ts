/** Shapes returned by the FastAPI backend (keep in sync with
 *  backend/app/schemas/dashboard.py). */

export type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

export type TrendPoint = { date: string; open_findings: number };

export type OpenPrSummary = {
  patch_id: string;
  mr_iid: number | null;
  title: string;
  cwe: string | null;
  severity: string;
  detected_label: string;
  check_state: "ok" | "running" | "failed" | "unknown";
};

export type ScanRunSummary = {
  id: string;
  commit_sha: string;
  branch: string;
  started_at: string;
  finished_at: string | null;
  status: string;
  finding_count: number;
  duration_label: string;
};

export type DashboardSummary = {
  repository_id: string;
  repository_name: string;
  repository_url: string;
  provider: string;
  health_score: number;
  health_score_delta_30d: number;
  open_findings: SeverityCounts;
  open_findings_total: number;
  sast_count: number;
  sca_count: number;
  open_pr_count: number;
  pr_check_breakdown: Record<string, number>;
  resolved_30d: number;
  median_detection_to_pr_seconds: number | null;
  trend_30d: TrendPoint[];
  open_prs: OpenPrSummary[];
  recent_runs: ScanRunSummary[];
  last_scan: ScanRunSummary | null;
};

export type FindingPatchSummary = {
  state: "none" | "proposed" | "validated" | "needs_review" | "published" | "merged" | "closed" | "rejected" | "discarded";
  mr_iid: number | null;
  draft: boolean;
  duplicate: boolean;
};

export type FindingListItem = {
  id: string;
  engine: "semgrep" | "trivy" | "gitleaks";
  rule_id: string;
  cwe_id: string | null;
  cwe_name: string | null;
  severity: string;
  message: string;
  file_path: string;
  start_line: number;
  end_line: number;
  language: string | null;
  pkg_name: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  created_at: string;
  detected_label: string;
  remediation_skip_reason: string | null;
  patch: FindingPatchSummary;
};

export type FindingListResponse = {
  items: FindingListItem[];
  total: number;
  page: number;
  page_size: number;
};

export type EventLogEntry = {
  event_type: string;
  created_at: string;
  payload: Record<string, unknown>;
};

export type PatchDetail = {
  id: string;
  finding_id: string;
  state: string;
  can_fix: boolean;
  cwe: string;
  explanation: string;
  fixed_code: string;
  original_unit: string | null;
  change_summary: string;
  confidence: number;
  residual_risk: string;
  discard_reason?: string | null;
  llm_model: string;
  unit_start_line: number;
  unit_end_line: number;
  val01_compiles: boolean | null;
  val01_tests_pass: boolean | null;
  val01_error: string | null;
  gate02_rule_cleared: boolean | null;
  gate02_diff_in_scope: boolean | null;
  gate02_out_of_scope_paths: unknown[] | null;
  published_mr_iid: number | null;
  mr_draft: boolean;
  duplicate_of_finding_id: string | null;
  published_at: string | null;
  created_at: string;
};

export type FindingDetail = FindingListItem & {
  repository_id: string;
  scan_run_id: string;
  branch: string | null;
  target_branch: string | null;
  false_positive: boolean;
  code_snippet: string | null;
  code_snippet_start: number;
  history: EventLogEntry[];
  latest_patch: PatchDetail | null;
};

export type KpiValue = {
  key: string;
  label: string;
  // null = metric is not computable yet on this dataset (e.g. true-negatives
  // need the CVEfixes verdicts introduced in Inc 6). Rendered as "—" by the UI.
  value: number | null;
  unit: "percent" | "seconds";
  numerator?: number | null;
  denominator?: number | null;
  note?: string | null;
};

export type MetricsBreakdownRow = {
  engine: string;
  // Renamed from tp_pct — see backend/app/api/metrics.py for the rationale:
  // we never actually computed precision; the number is "originating rule
  // cleared", which is a proxy until Inc 6 provides labelled data.
  rule_cleared_proxy_pct: number;
  syntactic_pct: number;
  functional_pct: number;
  median_time_seconds: number;
  sample_size?: number;
};

export type MetricsResponse = {
  period_label: string;
  kpis: KpiValue[];
  breakdown: MetricsBreakdownRow[];
  sample_size: number;
  note: string;
};

export type SastCategory = {
  key: string;       // 'A01'..'A10' | 'A00'
  tag: string;       // 'A01:2021' or '—'
  label: string;
  total: number;
  severities: SeverityCounts;
  cwes: string[];
};

export type SastCategoriesResponse = {
  repository_id: string | null;
  total: number;
  categories: SastCategory[];
};

export type GitLabAccessibleRepo = {
  gitlab_project_id: number;
  name: string;
  description: string | null;
  default_branch: string | null;
  web_url: string;
  http_url_to_repo: string;
  visibility: "public" | "internal" | "private";
  last_activity_at: string | null;
  already_connected: boolean;
};

export type ConnectedRepository = {
  id: string;
  name: string;
  url: string;
  gitlab_project_id: number | null;
  provider: string;
  active: boolean;
  created_at: string;
  added_by_username: string | null;
};

export type SeverityThreshold = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type EngineConfidence = "LOW" | "MEDIUM" | "HIGH";

export type RepositoryConfiguration = {
  repository_id: string;
  scan_sast_enabled: boolean;
  scan_sca_enabled: boolean;
  scan_on_push: boolean;
  scan_on_pr: boolean;
  severity_threshold: SeverityThreshold;
  min_engine_confidence: EngineConfidence;
  exclusion_paths: string[];
  excluded_rules: string[];
  output_language: string;
  confidence_threshold: number | null;
  project_context: boolean;
  project_context_budget: number;
  // null = this repo uses the deployment default sampling.
  llm_temperature: number | null;
  llm_top_p: number | null;
};

export type RepositoryConfigurationUpdate = Partial<Omit<RepositoryConfiguration, "repository_id">>;

export type RepoCapabilities = {
  access_level: number;
  can_review: boolean;
  can_configure: boolean;
};

export type SystemRuntime = {
  llm_endpoint: string;
  llm_model: string;
  llm_temperature: number;
  llm_top_p: number;
  llm_num_ctx: number;
  llm_seed: number;
  auto_publish_threshold: number;
  gitlab_url: string;
};

export type PullRequestSummary = {
  mr_iid: number | null;
  patch_id: string;
  title: string;
  severity: string;
  file_paths: string[];
  cwes: string[];
  fix_count: number;
  created_at: string;
  check_state: "ok" | "running" | "failed" | "unknown";
  state: "opened" | "merged" | "closed";
};

export type PullRequestFixItem = {
  patch_id: string;
  finding_id: string;
  cwe: string;
  severity: string;
  change_summary: string;
  file_path: string;
  pkg_name: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  val01_compiles: boolean | null;
  val01_tests_pass: boolean | null;
  gate02_rule_cleared: boolean | null;
  confidence: number;
};

export type PullRequestDetail = {
  mr_iid: number;
  title: string;
  severity: string;
  state: "opened" | "merged" | "closed";
  check_state: "ok" | "running" | "failed" | "unknown";
  fix_count: number;
  file_paths: string[];
  cwes: string[];
  created_at: string;
  published_at: string | null;
  branch_hint: string | null;
  draft: boolean;
  target_branch: string | null;
  web_url: string | null;
  severity_breakdown: SeverityCounts;
  fixes: PullRequestFixItem[];
};

export type HealthCheckKey = "gitlab" | "webhook" | "worker" | "llm" | "engines";

export type HealthCheck = { key: HealthCheckKey; ok: boolean; detail: string };

export type InitialScan = { scan_run_id: string; branch: string; commit_sha: string };

export type ScanProgress = {
  status: "queued" | "running" | "completed" | "failed";
  branch: string;
  commit_sha: string;
  findings: number;
  patches: number;
  error_message: string | null;
  finished_at: string | null;
};
