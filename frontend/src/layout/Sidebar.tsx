import { useState } from "react";
import { NavLink } from "react-router-dom";
import { dashboardApi } from "../api/endpoints";
import type { DashboardSummary } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useAuth } from "../auth/AuthProvider";
import { useConfirm } from "../components/ConfirmDialog";
import { useI18n } from "../i18n";
import { RepoSwitcher } from "./RepoSwitcher";

const SHIELD = (
  <svg
    width="24"
    height="24"
    viewBox="0 0 24 24"
    fill="none"
    stroke="var(--accent)"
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
  const [confirm, dialog] = useConfirm();

  return (
    <aside className="side">
      <NavLink to="/dashboard" className="brand">
        {SHIELD}
        Mendra
      </NavLink>

      <RepoSwitcher />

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
        <NavLink to="/hallazgos/falsos-positivos" className={({ isActive }) => (isActive ? "on" : "")}>
          <span>{t("nav.falsePositives")}</span>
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
        <ThemeToggle />
        {user && (
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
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
                fontSize: 11, color: "var(--accent)", flex: "none",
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
              onClick={async () => {
                const result = await confirm({
                  title: t("user.logoutConfirmTitle"),
                  body: t("user.logoutConfirmBody"),
                  confirmLabel: t("user.logoutConfirmLabel"),
                  tone: "danger",
                });
                if (result.ok) void logout();
              }}
              aria-label={t("user.logout")}
              title={t("user.logout")}
              style={{ padding: "0 8px", minHeight: 28 }}
            >
              ⎋
            </button>
          </div>
        )}
      </div>
      {dialog}
    </aside>
  );
}

function Count({ value }: { value: number | undefined }) {
  if (value === undefined) return null;
  return <span className="cnt mono">{value}</span>;
}

function ThemeToggle() {
  const [theme, setTheme] = useState<string>(
    () => document.documentElement.getAttribute("data-theme") ?? "dark"
  );

  function toggle() {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("mendra-theme", next);
    setTheme(next);
  }

  return (
    <button
      type="button"
      className="btn gh sm"
      onClick={toggle}
      aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
      title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
      style={{ justifyContent: "flex-start", gap: 8, padding: "0 6px" }}
    >
      {theme === "dark" ? (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
        </svg>
      ) : (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
        </svg>
      )}
      <span style={{ fontSize: 12 }}>{theme === "dark" ? "Light mode" : "Dark mode"}</span>
    </button>
  );
}
