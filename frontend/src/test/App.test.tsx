import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthProvider";
import { I18nProvider } from "../i18n";
import { RepoProvider } from "../repos/RepoContext";

type FetchHandler = (url: string) => { ok?: boolean; status?: number; body: unknown };

function stubFetch(handler: FetchHandler) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : (input as URL).toString();
      const { ok = true, status = 200, body } = handler(url);
      return {
        ok,
        status,
        statusText: ok ? "OK" : "ERR",
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => body,
      } as unknown as Response;
    })
  );
}

const DEFAULT_HANDLER: FetchHandler = (url) => {
  if (url.includes("/api/v1/auth/me")) {
    return {
      body: { id: "u1", username: "alice", email: "alice@example.com", name: "Alice", avatar_url: null },
    };
  }
  if (url.includes("/api/v1/repositories") && !url.includes("/connect")) {
    return {
      body: {
        items: [
          {
            id: "repo-1",
            name: "demo/app",
            url: "http://gitlab/demo/app.git",
            gitlab_project_id: 1,
            provider: "GitLab",
            active: true,
            created_at: new Date().toISOString(),
            added_by_username: "alice",
          },
        ],
      },
    };
  }
  if (url.includes("/api/v1/findings/sast-categories")) {
    return { body: { repository_id: null, total: 0, categories: [] } };
  }
  if (url.includes("/api/v1/dashboard")) {
    return {
      body: {
        repository_id: "repo-1",
        repository_name: "demo/app",
        health_score: 72,
        health_score_delta_30d: 6,
        open_findings: { critical: 3, high: 11, medium: 24, low: 17, info: 0 },
        open_findings_total: 55,
        sast_count: 31,
        sca_count: 24,
        open_pr_count: 6,
        pr_check_breakdown: { ok: 4, running: 1, failed: 1 },
        resolved_30d: 128,
        median_detection_to_pr_seconds: 702,
        trend_30d: Array.from({ length: 31 }, (_, i) => ({
          date: new Date(2026, 8, i + 1).toISOString().slice(0, 10),
          open_findings: 83 - i,
        })),
        open_prs: [],
        recent_runs: [],
        last_scan: null,
      },
    };
  }
  if (url.includes("/api/v1/findings")) {
    return { body: { items: [], total: 0, page: 1, page_size: 20 } };
  }
  if (url.includes("/api/v1/metrics")) {
    return {
      body: {
        period_label: "12 weeks",
        kpis: [
          { key: "rule_cleared_proxy_rate", label: "Originating rule cleared (proxy)", value: 91.4, unit: "percent", numerator: 37, denominator: 40 },
          { key: "true_negative_rate", label: "True negative rate", value: 0, unit: "percent" },
          { key: "syntactic_valid", label: "Syntactically valid patches", value: 94.8, unit: "percent" },
          { key: "functional_adequate", label: "Functionally adequate patches", value: 83.1, unit: "percent" },
          { key: "median_detection_to_pr", label: "Detection → PR (median)", value: 702, unit: "seconds" },
        ],
        breakdown: [],
        sample_size: 2,
        note: "mock",
      },
    };
  }
  return { ok: false, status: 404, body: { detail: "not found" } };
};

function renderAt(path: string) {
  return render(
    <I18nProvider>
      <MemoryRouter initialEntries={[path]}>
        <AuthProvider>
          <RepoProvider>
            <App />
          </RepoProvider>
        </AuthProvider>
      </MemoryRouter>
    </I18nProvider>
  );
}

describe("Mendra app shell (English default)", () => {
  beforeEach(() => {
    try { localStorage.removeItem("mendra:lang"); } catch { /* jsdom quirks */ }
    stubFetch(DEFAULT_HANDLER);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("renders Mendra in the sidebar on the dashboard route", async () => {
    renderAt("/dashboard");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Dashboard" })).toBeInTheDocument()
    );
    expect(screen.getAllByText(/Mendra/)[0]).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText("72")).toBeInTheDocument());
  });

  it("renders the setup wizard without the shell when at /onboarding", async () => {
    renderAt("/onboarding");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /Choose the repository/i })).toBeInTheDocument()
    );
    expect(screen.getByText("Step 1 of 4")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Principal" })).not.toBeInTheDocument();
  });

  it("renders the SCA findings heading and empty-state message in English", async () => {
    renderAt("/hallazgos/sca");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /SCA findings/ })).toBeInTheDocument()
    );
    await waitFor(() =>
      expect(screen.getByText(/No SCA findings/)).toBeInTheDocument()
    );
  });

  it("renders the SAST categories page with empty state in English", async () => {
    renderAt("/hallazgos/sast");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /SAST findings/ })).toBeInTheDocument()
    );
    await waitFor(() =>
      expect(screen.getByText(/No open SAST findings/)).toBeInTheDocument()
    );
  });

  it("renders metrics KPIs after fetch resolves (English labels)", async () => {
    renderAt("/metricas");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /Evaluation metrics/ })).toBeInTheDocument()
    );
    await waitFor(() =>
      expect(screen.getAllByText(/Originating rule cleared/).length).toBeGreaterThan(0)
    );
    expect(screen.getByText(/91\.4%/)).toBeInTheDocument();
  });

  it("redirects to /login when the session is anonymous", async () => {
    stubFetch((url) => {
      if (url.includes("/api/v1/auth/me")) return { ok: false, status: 401, body: { detail: "nope" } };
      return DEFAULT_HANDLER(url);
    });
    renderAt("/dashboard");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /^Sign in$/i })).toBeInTheDocument()
    );
  });
});
