import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { repositoriesApi } from "../api/endpoints";
import type { GitLabAccessibleRepo } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

export function AddRepositoryPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { reload, select } = useRepos();
  const [search, setSearch] = useState("");
  const [connectingId, setConnectingId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { status, data, error: loadError, reload: refetch } = useAsync<GitLabAccessibleRepo[]>(
    () => repositoriesApi.listAccessible(),
    []
  );

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    if (!q) return data;
    return data.filter(
      (r) =>
        r.name.toLowerCase().includes(q) ||
        (r.description ?? "").toLowerCase().includes(q)
    );
  }, [data, search]);

  async function handleConnect(repo: GitLabAccessibleRepo) {
    setError(null);
    setConnectingId(repo.gitlab_project_id);
    try {
      const connected = await repositoriesApi.connect(repo.gitlab_project_id);
      await reload();
      select(connected.id);
      navigate("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnectingId(null);
    }
  }

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("repos.breadcrumb")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("repos.addTitle")}</h1>
          <div className="mu" style={{ fontSize: 13, marginTop: 2 }}>
            {t("repos.addSubtitle")}
          </div>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <button type="button" className="btn sm" onClick={refetch}>
            {t("common.retry")}
          </button>
        </div>
      </div>

      <label className="search" style={{ maxWidth: 460 }}>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-3.5-3.5" />
        </svg>
        <input
          type="search"
          placeholder={t("repos.searchPlaceholder")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label={t("repos.searchPlaceholder")}
        />
      </label>

      {error && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("repos.connectError")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error}</p>
        </section>
      )}

      {status === "loading" && (
        <section className="card"><div className="mu">{t("repos.loading")}</div></section>
      )}

      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("repos.loadError")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{loadError.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={refetch}>
            {t("common.retry")}
          </button>
        </section>
      )}

      {status === "ok" && filtered.length === 0 && (
        <section className="card">
          <h2 style={{ marginBottom: 8 }}>{t("repos.emptyTitle")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>
            {search ? t("repos.emptyFiltered") : t("repos.emptyNoAccess")}
          </p>
        </section>
      )}

      {status === "ok" && filtered.length > 0 && (
        <section className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 12 }}>
          {filtered.map((repo) => (
            <RepoCard
              key={repo.gitlab_project_id}
              repo={repo}
              connecting={connectingId === repo.gitlab_project_id}
              onConnect={() => handleConnect(repo)}
            />
          ))}
        </section>
      )}
    </>
  );
}

function RepoCard({
  repo,
  connecting,
  onConnect,
}: {
  repo: GitLabAccessibleRepo;
  connecting: boolean;
  onConnect: () => void;
}) {
  const { t, rel } = useI18n();
  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div>
        <div className="mono" style={{ fontSize: 13, fontWeight: 500 }}>{repo.name}</div>
        {repo.description && (
          <p className="mu" style={{ fontSize: 12, margin: "4px 0 0", maxWidth: 420 }}>
            {repo.description}
          </p>
        )}
      </div>
      <div className="mu" style={{ fontSize: 11, display: "flex", gap: 10, flexWrap: "wrap" }}>
        <span>
          <span className={`tag ${repo.visibility === "public" ? "" : "t-no"}`} style={{ fontSize: 10 }}>
            {t(`repos.visibility.${repo.visibility}`)}
          </span>
        </span>
        {repo.default_branch && (<span className="mono">⌥ {repo.default_branch}</span>)}
        {repo.last_activity_at && (<span>{rel(repo.last_activity_at)}</span>)}
      </div>
      <div style={{ marginTop: "auto", display: "flex", justifyContent: "flex-end" }}>
        {repo.already_connected ? (
          <span className="tag t-ok">{t("repos.alreadyConnected")}</span>
        ) : (
          <button type="button" className="btn sm pri" onClick={onConnect} disabled={connecting}>
            {connecting ? t("repos.connecting") : t("repos.connect")}
          </button>
        )}
      </div>
    </div>
  );
}
