import { api } from "./client";
import type {
  ConnectedRepository,
  DashboardSummary,
  FindingDetail,
  FindingListResponse,
  GitLabAccessibleRepo,
  HealthCheck,
  InitialScan,
  MetricsResponse,
  PatchDetail,
  RepoCapabilities,
  PullRequestDetail,
  PullRequestSummary,
  RepositoryConfiguration,
  RepositoryConfigurationUpdate,
  ScanProgress,
  SastCategoriesResponse,
  SystemRuntime,
} from "./types";

export const dashboardApi = {
  summary: (repositoryId?: string) =>
    api.get<DashboardSummary>(
      `/api/v1/dashboard${repositoryId ? `?repository_id=${repositoryId}` : ""}`
    ),
};

export const findingsApi = {
  sastCategories: (repositoryId?: string) =>
    api.get<SastCategoriesResponse>(
      `/api/v1/findings/sast-categories${repositoryId ? `?repository_id=${repositoryId}` : ""}`
    ),
  list: (params: {
    severity?: string;
    engine?: "SAST" | "SCA" | "SECRETS";
    owasp_category?: string;
    patch_state?: string;
    search?: string;
    sort_by?: "severity" | "recent";
    false_positives?: boolean;
    page?: number;
    page_size?: number;
    repository_id?: string;
  }) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    }
    const suffix = qs.toString();
    return api.get<FindingListResponse>(`/api/v1/findings${suffix ? `?${suffix}` : ""}`);
  },
  get: (id: string) => api.get<FindingDetail>(`/api/v1/findings/${id}`),
  markFalsePositive: (id: string, reason?: string) =>
    api.post<{ status: string }>(`/api/v1/findings/${id}/false-positive`, reason ? { reason } : {}),
  unmarkFalsePositive: (id: string) =>
    api.delete<{ status: string }>(`/api/v1/findings/${id}/false-positive`),
};

export const patchesApi = {
  get: (id: string) => api.get<PatchDetail>(`/api/v1/patches/${id}`),
  publish: (id: string) =>
    api.post<{ status: string; patch_id: string }>(
      `/api/v1/patches/${id}/publish`,
      {}
    ),
  discard: (id: string, reason?: string) =>
    api.post<{ status: string; patch_id: string }>(
      `/api/v1/patches/${id}/discard`,
      reason ? { reason } : {}
    ),
  merge: (id: string, removeDraft = false) =>
    api.post<{ status: string; mr_iid: number }>(
      `/api/v1/patches/${id}/merge`,
      { remove_draft: removeDraft }
    ),
  ready: (id: string) =>
    api.post<{ status: string; mr_iid: number }>(`/api/v1/patches/${id}/ready`, {}),
  close: (id: string) =>
    api.post<{ status: string; mr_iid: number }>(`/api/v1/patches/${id}/close`, {}),
  reopen: (id: string) =>
    api.post<{ status: string; mr_iid: number }>(`/api/v1/patches/${id}/reopen`, {}),
};

export const pullRequestsApi = {
  list: (state: "opened" | "merged" | "closed" | "all" = "opened", repositoryId?: string) =>
    api.get<PullRequestSummary[]>(
      `/api/v1/pull-requests?state=${state}${repositoryId ? `&repository_id=${repositoryId}` : ""}`
    ),
  get: (mrIid: number, repositoryId?: string) =>
    api.get<PullRequestDetail>(
      `/api/v1/pull-requests/${mrIid}${repositoryId ? `?repository_id=${repositoryId}` : ""}`
    ),
};

export const metricsApi = {
  get: (period: "4w" | "12w" | "6mo" = "12w") =>
    api.get<MetricsResponse>(`/api/v1/metrics?period=${period}`),
};

export const settingsApi = {
  getConfiguration: (repositoryId: string) =>
    api.get<RepositoryConfiguration>(`/api/v1/repositories/${repositoryId}/configuration`),
  updateConfiguration: (repositoryId: string, patch: RepositoryConfigurationUpdate) =>
    api.put<RepositoryConfiguration>(`/api/v1/repositories/${repositoryId}/configuration`, patch),
  getSystemRuntime: () => api.get<SystemRuntime>("/api/v1/system/runtime"),
};

export const repositoriesApi = {
  listConnected: () =>
    api.get<{ items: ConnectedRepository[] }>("/api/v1/repositories"),
  listAccessible: () =>
    api.get<GitLabAccessibleRepo[]>("/api/v1/gitlab/accessible-repos"),
  connect: (gitlab_project_id: number) =>
    api.post<ConnectedRepository>("/api/v1/repositories/connect", { gitlab_project_id }),
  capabilities: (id: string) =>
    api.get<RepoCapabilities>(`/api/v1/repositories/${id}/capabilities`),
  disconnect: (id: string) =>
    fetch(`/api/v1/repositories/${id}`, { method: "DELETE", credentials: "include" }).then((r) => {
      if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
    }),
};

export const onboardingApi = {
  health: (repositoryId: string) =>
    api.get<{ checks: HealthCheck[] }>(`/api/v1/repositories/${repositoryId}/health`),
  initialScan: (repositoryId: string) =>
    api.post<InitialScan>(`/api/v1/repositories/${repositoryId}/initial-scan`, {}),
  progress: (scanRunId: string) => api.get<ScanProgress>(`/api/v1/scans/${scanRunId}/progress`),
};
