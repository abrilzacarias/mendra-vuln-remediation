import { api } from "./client";
import type {
  DashboardSummary,
  FindingDetail,
  FindingListResponse,
  MetricsResponse,
  PatchDetail,
  PullRequestDetail,
  PullRequestSummary,
  SastCategoriesResponse,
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
};

export const patchesApi = {
  get: (id: string) => api.get<PatchDetail>(`/api/v1/patches/${id}`),
};

export const pullRequestsApi = {
  list: (state: "opened" | "merged" | "closed" | "all" = "opened") =>
    api.get<PullRequestSummary[]>(`/api/v1/pull-requests?state=${state}`),
  get: (mrIid: number) =>
    api.get<PullRequestDetail>(`/api/v1/pull-requests/${mrIid}`),
};

export const metricsApi = {
  get: (period: "4w" | "12w" | "6mo" = "12w") =>
    api.get<MetricsResponse>(`/api/v1/metrics?period=${period}`),
};
