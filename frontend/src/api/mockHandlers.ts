/**
 * Dev-only mock API handlers. Activated when VITE_DEV_MOCK_API=true.
 * Returns realistic fixture data so every page renders without a backend.
 */

import type {
  ConnectedRepository,
  DashboardSummary,
  FindingDetail,
  FindingListResponse,
  GitLabAccessibleRepo,
  HealthCheck,
  MetricsResponse,
  PatchDetail,
  PullRequestDetail,
  PullRequestSummary,
  RepositoryConfiguration,
  SastCategoriesResponse,
  ScanProgress,
  SystemRuntime,
  InitialScan,
} from "./types";

// ── fixtures ──────────────────────────────────────────────────────────────────

const REPO_ID = "repo-001";
const FINDING_IDS = ["f-001", "f-002", "f-003", "f-004", "f-005"];

const dashboard: DashboardSummary = {
  repository_id: REPO_ID,
  repository_name: "acme/payments-service",
  repository_url: "http://gitlab.local/acme/payments-service",
  provider: "gitlab",
  health_score: 74,
  health_score_delta_30d: 6,
  open_findings: { critical: 2, high: 5, medium: 11, low: 8, info: 3 },
  open_findings_total: 29,
  sast_count: 18,
  sca_count: 11,
  open_pr_count: 3,
  pr_check_breakdown: { ok: 2, running: 1, failed: 0 },
  resolved_30d: 14,
  median_detection_to_pr_seconds: 182,
  trend_30d: Array.from({ length: 30 }, (_, i) => ({
    date: new Date(Date.now() - (29 - i) * 86400000).toISOString().slice(0, 10),
    open_findings: 35 - Math.floor(i * 0.2) + (i % 4 === 0 ? 2 : 0),
  })),
  open_prs: [
    { patch_id: "p-001", mr_iid: 42, title: "fix(sql): parameterize raw query in UserRepository", cwe: "CWE-89", severity: "CRITICAL", detected_label: "SQL Injection", check_state: "ok" },
    { patch_id: "p-002", mr_iid: 43, title: "fix(deps): upgrade lodash to 4.17.21", cwe: "CWE-1035", severity: "HIGH", detected_label: "Prototype Pollution", check_state: "running" },
    { patch_id: "p-003", mr_iid: null, title: "fix(secrets): replace hardcoded JWT secret with env var", cwe: "CWE-798", severity: "CRITICAL", detected_label: "Hardcoded Secret", check_state: "unknown" },
  ],
  recent_runs: [
    { id: "run-001", commit_sha: "a1b2c3d", branch: "main", started_at: new Date(Date.now() - 3600000).toISOString(), finished_at: new Date(Date.now() - 3540000).toISOString(), status: "completed", finding_count: 29, duration_label: "1m 02s" },
    { id: "run-002", commit_sha: "e4f5a6b", branch: "feature/auth-refactor", started_at: new Date(Date.now() - 86400000).toISOString(), finished_at: new Date(Date.now() - 86340000).toISOString(), status: "completed", finding_count: 31, duration_label: "58s" },
  ],
  last_scan: { id: "run-001", commit_sha: "a1b2c3d", branch: "main", started_at: new Date(Date.now() - 3600000).toISOString(), finished_at: new Date(Date.now() - 3540000).toISOString(), status: "completed", finding_count: 29, duration_label: "1m 02s" },
};

const sastCategories: SastCategoriesResponse = {
  repository_id: REPO_ID,
  total: 18,
  categories: [
    { key: "A03", tag: "A03:2021", label: "Injection", total: 5, severities: { critical: 2, high: 2, medium: 1, low: 0, info: 0 }, cwes: ["CWE-89", "CWE-78"] },
    { key: "A02", tag: "A02:2021", label: "Cryptographic Failures", total: 4, severities: { critical: 0, high: 2, medium: 2, low: 0, info: 0 }, cwes: ["CWE-798", "CWE-327"] },
    { key: "A05", tag: "A05:2021", label: "Security Misconfiguration", total: 3, severities: { critical: 0, high: 1, medium: 2, low: 0, info: 0 }, cwes: ["CWE-16"] },
    { key: "A06", tag: "A06:2021", label: "Vulnerable Components", total: 6, severities: { critical: 0, high: 0, medium: 6, low: 0, info: 0 }, cwes: ["CWE-1035"] },
  ],
};

const makeFinding = (i: number): FindingDetail => ({
  id: FINDING_IDS[i],
  engine: i < 3 ? "semgrep" : i === 3 ? "trivy" : "gitleaks",
  rule_id: ["sql-injection", "hardcoded-secret", "path-traversal", "lodash-prototype-pollution", "jwt-hardcoded"][i],
  cwe_id: ["CWE-89", "CWE-798", "CWE-22", "CWE-1035", "CWE-798"][i],
  severity: ["CRITICAL", "CRITICAL", "HIGH", "HIGH", "MEDIUM"][i],
  message: [
    "Raw SQL query built from user input — use parameterized queries.",
    "Hardcoded JWT secret detected in source code.",
    "User-controlled path used in file read without sanitization.",
    "lodash <4.17.21 is vulnerable to prototype pollution (CVE-2020-8203).",
    "JWT secret read from environment but default value is hardcoded.",
  ][i],
  file_path: ["src/repositories/UserRepository.ts", "src/config/auth.ts", "src/utils/fileReader.ts", "package.json", "src/middleware/jwt.ts"][i],
  start_line: [42, 8, 17, 1, 23][i],
  end_line: [48, 8, 22, 1, 25][i],
  language: i < 3 || i === 4 ? "typescript" : null,
  pkg_name: i === 3 ? "lodash" : null,
  installed_version: i === 3 ? "4.17.11" : null,
  fixed_version: i === 3 ? "4.17.21" : null,
  created_at: new Date(Date.now() - (i + 1) * 86400000 * 2).toISOString(),
  detected_label: ["SQL Injection", "Hardcoded Secret", "Path Traversal", "Prototype Pollution", "Hardcoded Secret"][i],
  remediation_skip_reason: i === 2 ? "low_confidence" : null,
  patch: {
    state: (["proposed", "published", "none", "validated", "discarded"] as const)[i],
    mr_iid: i === 1 ? 42 : null,
    draft: false,
    duplicate: false,
  },
  repository_id: REPO_ID,
  scan_run_id: "run-001",
  branch: "main",
  false_positive: false,
  cwe_name: ["SQL Injection", "Use of Hard-coded Credentials", "Path Traversal", "Third-party Component Vulnerability", "Use of Hard-coded Credentials"][i],
  code_snippet: [
    'const rows = await db.query(`SELECT * FROM users WHERE email = \'${email}\'`);',
    "export const JWT_SECRET = 'super-secret-key-do-not-share';",
    "const data = fs.readFileSync(`./uploads/${req.params.filename}`);",
    null,
    "const secret = process.env.JWT_SECRET ?? 'fallback-secret';",
  ][i],
  code_snippet_start: [40, 7, 15, 0, 22][i],
  history: [
    { event_type: "finding_created", created_at: new Date(Date.now() - 86400000 * 4).toISOString(), payload: {} },
    { event_type: "patch_proposed", created_at: new Date(Date.now() - 86400000 * 3).toISOString(), payload: { patch_id: "p-00" + (i + 1) } },
  ],
  latest_patch: i === 2 ? null : {
    id: `p-00${i + 1}`,
    finding_id: FINDING_IDS[i],
    state: (["proposed", "published", "none", "validated", "discarded"] as const)[i === 2 ? 2 : i],
    can_fix: i !== 4,
    cwe: ["CWE-89", "CWE-798", "CWE-22", "CWE-1035", "CWE-798"][i],
    explanation: "The fix replaces the interpolated query with a parameterized statement, eliminating the injection vector.",
    fixed_code: "const rows = await db.query('SELECT * FROM users WHERE email = $1', [email]);",
    original_unit: "const rows = await db.query(`SELECT * FROM users WHERE email = '${email}'`);",
    change_summary: "Replaced string interpolation with parameterized query placeholder.",
    confidence: [0.92, 0.88, 0, 0.75, 0.3][i],
    residual_risk: i === 1 ? "Secret still present in git history — rotate immediately." : "None identified.",
    discard_reason: i === 4 ? "Confidence below threshold (0.30 < 0.60)" : null,
    llm_model: "qwen2.5-coder:7b",
    unit_start_line: [42, 8, 0, 1, 23][i],
    unit_end_line: [48, 8, 0, 5, 25][i],
    val01_compiles: i < 2 ? true : null,
    val01_tests_pass: i < 2 ? true : null,
    val01_error: null,
    gate02_rule_cleared: i < 2 ? true : null,
    gate02_diff_in_scope: i < 2 ? true : null,
    gate02_out_of_scope_paths: null,
    published_mr_iid: i === 1 ? 42 : null,
    mr_draft: false,
    duplicate_of_finding_id: null,
    published_at: i === 1 ? new Date(Date.now() - 86400000).toISOString() : null,
    created_at: new Date(Date.now() - 86400000 * 3).toISOString(),
  },
});

const findings: FindingDetail[] = FINDING_IDS.map((_, i) => makeFinding(i));

const findingListResponse: FindingListResponse = {
  items: findings,
  total: findings.length,
  page: 1,
  page_size: 20,
};

const pullRequests: PullRequestSummary[] = [
  { mr_iid: 42, patch_id: "p-001", title: "fix(sql): parameterize raw query in UserRepository", severity: "CRITICAL", file_paths: ["src/repositories/UserRepository.ts"], cwes: ["CWE-89"], fix_count: 1, created_at: new Date(Date.now() - 86400000).toISOString(), check_state: "ok", state: "opened" },
  { mr_iid: 43, patch_id: "p-002", title: "fix(deps): upgrade lodash to 4.17.21", severity: "HIGH", file_paths: ["package.json"], cwes: ["CWE-1035"], fix_count: 1, created_at: new Date(Date.now() - 3600000 * 5).toISOString(), check_state: "running", state: "opened" },
  { mr_iid: 38, patch_id: "p-005", title: "fix(crypto): replace hardcoded secret with env var read", severity: "CRITICAL", file_paths: ["src/config/auth.ts"], cwes: ["CWE-798"], fix_count: 2, created_at: new Date(Date.now() - 86400000 * 5).toISOString(), check_state: "ok", state: "merged" },
];

const pullRequestDetail: PullRequestDetail = {
  mr_iid: 42,
  title: "fix(sql): parameterize raw query in UserRepository",
  severity: "CRITICAL",
  state: "opened",
  check_state: "ok",
  fix_count: 1,
  file_paths: ["src/repositories/UserRepository.ts"],
  cwes: ["CWE-89"],
  created_at: new Date(Date.now() - 86400000).toISOString(),
  published_at: new Date(Date.now() - 86400000).toISOString(),
  branch_hint: "mendra/fix-cwe-89-f-001",
  draft: false,
  target_branch: "main",
  web_url: "http://gitlab.local/acme/payments-service/-/merge_requests/42",
  severity_breakdown: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
  fixes: [
    { patch_id: "p-001", finding_id: "f-001", cwe: "CWE-89", severity: "CRITICAL", change_summary: "Replaced string interpolation with parameterized query placeholder.", file_path: "src/repositories/UserRepository.ts", pkg_name: null, installed_version: null, fixed_version: null, val01_compiles: true, val01_tests_pass: true, gate02_rule_cleared: true, confidence: 0.92 },
  ],
};

const metrics: MetricsResponse = {
  period_label: "Last 12 weeks",
  sample_size: 43,
  note: "Precision proxy uses rule-cleared rate; true-positive labels pending Inc 6.",
  kpis: [
    { key: "rule_cleared_proxy_rate", label: "Rule-cleared rate (precision proxy)", value: 86.0, unit: "percent", numerator: 37, denominator: 43 },
    { key: "syntactic_valid", label: "Syntactic validity", value: 95.3, unit: "percent", numerator: 41, denominator: 43 },
    { key: "functional_adequate", label: "Functional validity", value: 81.4, unit: "percent", numerator: 35, denominator: 43 },
    { key: "median_detection_to_pr", label: "Median detection → PR", value: 182, unit: "seconds", numerator: 40, denominator: null },
  ],
  breakdown: [
    { engine: "SAST", rule_cleared_proxy_pct: 88.0, syntactic_pct: 96.0, functional_pct: 83.0, median_time_seconds: 165, sample_size: 28 },
    { engine: "SCA", rule_cleared_proxy_pct: 82.0, syntactic_pct: 93.0, functional_pct: 78.0, median_time_seconds: 210, sample_size: 15 },
  ],
};

const repoConfig: RepositoryConfiguration = {
  repository_id: REPO_ID,
  scan_sast_enabled: true,
  scan_sca_enabled: true,
  scan_on_push: true,
  scan_on_pr: true,
  severity_threshold: "MEDIUM",
  min_engine_confidence: "MEDIUM",
  exclusion_paths: ["tests/fixtures/**", "docs/**"],
  excluded_rules: [],
  output_language: "python",
  confidence_threshold: null,
  project_context: false,
  project_context_budget: 1024,
  llm_temperature: null,
  llm_top_p: null,
};

const systemRuntime: SystemRuntime = {
  llm_endpoint: "http://localhost:11434",
  llm_model: "qwen2.5-coder:7b",
  llm_temperature: 0,
  llm_top_p: 0.1,
  llm_num_ctx: 8192,
  llm_seed: 42,
  auto_publish_threshold: 0.9,
  gitlab_url: "http://gitlab.local",
};

const connectedRepos: ConnectedRepository[] = [
  { id: REPO_ID, name: "acme/payments-service", url: "http://gitlab.local/acme/payments-service", gitlab_project_id: 12, provider: "gitlab", active: true, created_at: new Date(Date.now() - 86400000 * 30).toISOString(), added_by_username: "dev" },
];

const accessibleRepos: GitLabAccessibleRepo[] = [
  { gitlab_project_id: 12, name: "acme/payments-service", description: "Core payment processing service", default_branch: "main", web_url: "http://gitlab.local/acme/payments-service", http_url_to_repo: "http://gitlab.local/acme/payments-service.git", visibility: "private", last_activity_at: new Date().toISOString(), already_connected: true },
  { gitlab_project_id: 15, name: "acme/api-gateway", description: "Public API gateway", default_branch: "main", web_url: "http://gitlab.local/acme/api-gateway", http_url_to_repo: "http://gitlab.local/acme/api-gateway.git", visibility: "internal", last_activity_at: new Date(Date.now() - 3600000).toISOString(), already_connected: false },
];

const healthChecks: HealthCheck[] = [
  { key: "gitlab", ok: true, detail: "Connected — GitLab CE 16.11" },
  { key: "webhook", ok: true, detail: "Webhook reachable" },
  { key: "worker", ok: true, detail: "1 worker online" },
  { key: "llm", ok: true, detail: "qwen2.5-coder:7b loaded" },
  { key: "engines", ok: true, detail: "semgrep 1.90 · trivy 0.56 · gitleaks 8.21" },
];

const scanProgress: ScanProgress = {
  status: "completed",
  branch: "main",
  commit_sha: "a1b2c3d",
  findings: 29,
  patches: 7,
  error_message: null,
  finished_at: new Date(Date.now() - 60000).toISOString(),
};

const initialScan: InitialScan = {
  scan_run_id: "run-001",
  branch: "main",
  commit_sha: "a1b2c3d",
};

// ── router ────────────────────────────────────────────────────────────────────

function delay<T>(value: T, ms = 300): Promise<T> {
  return new Promise((resolve) => setTimeout(() => resolve(value), ms));
}

export async function mockRequest(method: string, path: string): Promise<unknown> {
  const url = new URL(path, "http://localhost");
  const p = url.pathname;

  // auth
  if (method === "GET" && p === "/api/v1/auth/me")
    return delay({ id: "0", username: "dev", email: "dev@local", name: "Dev User", avatar_url: null, has_gitlab: true });

  // dashboard
  if (method === "GET" && p === "/api/v1/dashboard")
    return delay(dashboard);

  // findings
  if (method === "GET" && p === "/api/v1/findings/sast-categories")
    return delay(sastCategories);

  if (method === "GET" && p === "/api/v1/findings") {
    const engine = url.searchParams.get("engine");
    const fp = url.searchParams.get("false_positives");
    let items = findingListResponse.items;
    if (engine === "SAST") items = items.filter((f) => f.engine === "semgrep");
    if (engine === "SCA") items = items.filter((f) => f.engine === "trivy");
    if (engine === "SECRETS") items = items.filter((f) => f.engine === "gitleaks");
    if (fp === "true") items = items.filter((f) => f.patch.state === "none");
    return delay({ ...findingListResponse, items, total: items.length });
  }

  const findingMatch = p.match(/^\/api\/v1\/findings\/([\w-]+)$/);
  if (findingMatch) {
    if (method === "GET") {
      const f = findings.find((x) => x.id === findingMatch[1]) ?? findings[0];
      return delay(f);
    }
    if (method === "POST" || method === "DELETE") return delay({ status: "ok" });
  }

  // patches
  const patchMatch = p.match(/^\/api\/v1\/patches\/([\w-]+)(\/\w+)?$/);
  if (patchMatch) {
    if (method === "GET") {
      const patch = findings.find((f) => f.latest_patch?.id === patchMatch[1])?.latest_patch ?? findings[0].latest_patch!;
      return delay(patch as PatchDetail);
    }
    return delay({ status: "ok", patch_id: patchMatch[1], mr_iid: 42 });
  }

  // pull requests
  if (method === "GET" && p === "/api/v1/pull-requests") {
    const state = url.searchParams.get("state") ?? "opened";
    const filtered = state === "all" ? pullRequests : pullRequests.filter((pr) => pr.state === state);
    return delay(filtered);
  }

  const prMatch = p.match(/^\/api\/v1\/pull-requests\/(\d+)$/);
  if (prMatch && method === "GET") return delay(pullRequestDetail);

  // metrics
  if (method === "GET" && p === "/api/v1/metrics") return delay(metrics);

  // repositories
  if (method === "GET" && p === "/api/v1/repositories") return delay({ items: connectedRepos });
  if (method === "GET" && p === "/api/v1/gitlab/accessible-repos") return delay(accessibleRepos);
  if (method === "POST" && p === "/api/v1/repositories/connect") return delay(connectedRepos[0]);

  const repoConfigMatch = p.match(/^\/api\/v1\/repositories\/([\w-]+)\/configuration$/);
  if (repoConfigMatch) {
    if (method === "GET") return delay(repoConfig);
    if (method === "PUT") return delay(repoConfig);
  }

  const repoHealthMatch = p.match(/^\/api\/v1\/repositories\/([\w-]+)\/health$/);
  if (repoHealthMatch) return delay({ checks: healthChecks });

  const repoScanMatch = p.match(/^\/api\/v1\/repositories\/([\w-]+)\/initial-scan$/);
  if (repoScanMatch) return delay(initialScan);

  // scans
  const scanProgressMatch = p.match(/^\/api\/v1\/scans\/([\w-]+)\/progress$/);
  if (scanProgressMatch) return delay(scanProgress);

  // system
  if (method === "GET" && p === "/api/v1/system/runtime") return delay(systemRuntime);

  // auth logout
  if (method === "POST" && p === "/api/v1/auth/logout") return delay({ status: "ok" });

  console.warn(`[mock] unhandled ${method} ${path}`);
  return delay({});
}
