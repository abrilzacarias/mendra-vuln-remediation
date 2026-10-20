import { NavLink } from "react-router-dom";
import { dashboardApi } from "../api/endpoints";
import type { DashboardSummary } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";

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
  const { data } = useAsync<DashboardSummary>(() => dashboardApi.summary(), []);

  return (
    <aside className="side">
      <NavLink to="/dashboard" className="brand">
        {SHIELD}
        Mendra
      </NavLink>

      <div className="repo">
        <span className="mono" style={{ fontSize: 12.5 }}>
          {data?.repository_name ?? t("nav.noRepo")}
        </span>
        <span className="mu">GitHub · main, develop, release/*</span>
      </div>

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
      </div>
    </aside>
  );
}

function Count({ value }: { value: number | undefined }) {
  if (value === undefined) return null;
  return <span className="cnt mono">{value}</span>;
}
