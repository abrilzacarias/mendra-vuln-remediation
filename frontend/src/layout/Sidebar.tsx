import { NavLink } from "react-router-dom";
import { dashboardApi } from "../api/endpoints";
import type { DashboardSummary } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useAuth } from "../auth/AuthProvider";
import { useI18n } from "../i18n";
import { RepoSwitcher } from "./RepoSwitcher";

const SHIELD = (
  <svg
    width="24"
    height="24"
    viewBox="0 0 24 24"
    fill="none"
    stroke="#8E84F7"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

export function Sidebar() {
  const { t } = useI18n();
  const { user, logout } = useAuth();
  const { data } = useAsync<DashboardSummary>(() => dashboardApi.summary(), []);

  return (
    <aside className="side">
      <NavLink to="/dashboard" className="brand">
        {SHIELD}
        Mendra
      </NavLink>

      <RepoSwitcher />
      {/* `data` is kept as a lightweight consumer check so the dashboard call warms the cache */}
      {data && null}

      <nav className="nav" aria-label="Principal">
        <NavLink to="/dashboard" className={({ isActive }) => (isActive ? "on" : "")} end>
          <span>{t("nav.dashboard")}</span>
        </NavLink>
        <NavLink to="/hallazgos/sast" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.sast")}</span>
          <Count value={data?.sast_count} />
        </NavLink>
        <NavLink to="/hallazgos/sca" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.sca")}</span>
          <Count value={data?.sca_count} />
        </NavLink>
        <NavLink to="/pull-requests" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.pullRequests")}</span>
          <Count value={data?.open_pr_count} />
        </NavLink>
        <NavLink to="/metricas" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.metrics")}</span>
        </NavLink>
        <NavLink to="/configuracion" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.config")}</span>
        </NavLink>
      </nav>

      <div className="sf">
        <div>
          <span className="dot" />
          {t("nav.runnerOnline")}
        </div>
        <div>
          <span className="dot" />
          {t("nav.llmLatency", { ms: 412 })}
        </div>
        <div className="mono" style={{ fontSize: 11 }}>
          v0.9.2 · self-hosted
        </div>
        {user && (
          <div style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            marginTop: 4,
            paddingTop: 10,
            borderTop: "1px solid #1E2530",
          }}>
            {user.avatar_url ? (
              <img
                src={user.avatar_url}
                alt=""
                width={24}
                height={24}
                style={{ borderRadius: "50%", flex: "none" }}
              />
            ) : (
              <div style={{
                width: 24, height: 24, borderRadius: "50%",
                background: "var(--accent-bg)",
                display: "flex", alignItems: "center", justifyContent: "center",
                fontSize: 11, color: "#fff", flex: "none",
              }}>
                {(user.name || user.username).slice(0, 1).toUpperCase()}
              </div>
            )}
            <span style={{ fontSize: 12, flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {user.name || user.username}
            </span>
            <button
              type="button"
              className="btn gh sm"
              onClick={() => void logout()}
              aria-label={t("user.logout")}
              title={t("user.logout")}
              style={{ padding: "0 8px", minHeight: 28 }}
            >
              ⎋
            </button>
          </div>
        )}
      </div>
    </aside>
  );
}

function Count({ value }: { value: number | undefined }) {
  if (value === undefined) return null;
  return <span className="cnt mono">{value}</span>;
}
