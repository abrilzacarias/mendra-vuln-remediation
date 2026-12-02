import { useState } from "react";
import { NavLink } from "react-router-dom";
import { dashboardApi } from "../api/endpoints";
import type { DashboardSummary } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useAuth } from "../auth/AuthProvider";
import { useConfirm } from "../components/ConfirmDialog";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";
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

const i = { w: 18, h: 18, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.8, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true };

const NAV_ICON = {
  dashboard: <svg {...i}><rect x="3" y="3" width="7" height="9" rx="1" /><rect x="14" y="3" width="7" height="5" rx="1" /><rect x="14" y="12" width="7" height="9" rx="1" /><rect x="3" y="16" width="7" height="5" rx="1" /></svg>,
  sast: <svg {...i}><path d="m8 9-3 3 3 3M16 9l3 3-3 3M13 5l-2 14" /></svg>,
  sca: <svg {...i}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" /><path d="m3.3 7 8.7 5 8.7-5M12 22V12" /></svg>,
  fp: <svg {...i}><circle cx="12" cy="12" r="9" /><path d="m5.6 5.6 12.8 12.8" /></svg>,
  pr: <svg {...i}><circle cx="6" cy="6" r="2.5" /><circle cx="6" cy="18" r="2.5" /><circle cx="18" cy="18" r="2.5" /><path d="M6 8.5v7M18 9v6M18 9a3 3 0 0 0-3-3h-3" /></svg>,
  metrics: <svg {...i}><path d="M4 20V10M10 20V4M16 20v-7M22 20H2" /></svg>,
  config: <svg {...i}><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6" /></svg>,
};

const ChevronLeft = (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m15 6-6 6 6 6" />
  </svg>
);

const LogoutIcon = (
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />
  </svg>
);

export function Sidebar() {
  const { t } = useI18n();
  const { user, logout } = useAuth();
  const repos = useRepos();
  const repoId = repos.status === "ready" ? repos.selected?.id ?? undefined : undefined;
  const { data } = useAsync<DashboardSummary>(() => dashboardApi.summary(repoId), [repoId]);
  const [confirm, dialog] = useConfirm();
  const [collapsed, setCollapsed] = useState<boolean>(
    () => localStorage.getItem("mendra-sidebar-collapsed") === "1",
  );

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      localStorage.setItem("mendra-sidebar-collapsed", next ? "1" : "0");
      return next;
    });
  };

  return (
    <aside className={`side${collapsed ? " col" : ""}`}>
      <div className="side-head">
        <NavLink to="/dashboard" className="brand" title="Mendra">
          {SHIELD}
          <span className="side-label">Mendra</span>
        </NavLink>
        <button
          type="button"
          className="side-toggle"
          onClick={toggleCollapsed}
          aria-label={collapsed ? t("nav.expand") : t("nav.collapse")}
          title={collapsed ? t("nav.expand") : t("nav.collapse")}
        >
          {ChevronLeft}
        </button>
      </div>

      <div className="side-repo">
        <RepoSwitcher />
      </div>

      <nav className="nav" aria-label="Principal">
        <NavItem to="/dashboard" icon={NAV_ICON.dashboard} label={t("nav.dashboard")} collapsed={collapsed} end />
        <NavItem to="/hallazgos/sast" icon={NAV_ICON.sast} label={t("nav.sast")} collapsed={collapsed} count={data?.sast_count} />
        <NavItem to="/hallazgos/sca" icon={NAV_ICON.sca} label={t("nav.sca")} collapsed={collapsed} count={data?.sca_count} />
        <NavItem to="/hallazgos/falsos-positivos" icon={NAV_ICON.fp} label={t("nav.falsePositives")} collapsed={collapsed} />
        <NavItem to="/pull-requests" icon={NAV_ICON.pr} label={t("nav.pullRequests")} collapsed={collapsed} count={data?.open_pr_count} />
        <NavItem to="/metricas" icon={NAV_ICON.metrics} label={t("nav.metrics")} collapsed={collapsed} />
        <NavItem to="/configuracion" icon={NAV_ICON.config} label={t("nav.config")} collapsed={collapsed} />
      </nav>

      <div className="sf">
        <ThemeToggle collapsed={collapsed} />
        {user && (
          <div className="side-user">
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
            <span className="side-label" style={{ fontSize: 12, flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {user.name || user.username}
            </span>
            <button
              type="button"
              className="btn gh sm side-label"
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
              style={{ padding: collapsed ? 0 : "0 8px", minHeight: 28 }}
            >
              {LogoutIcon}
            </button>
          </div>
        )}
      </div>
      {dialog}
    </aside>
  );
}

function NavItem({ to, icon, label, collapsed, count, end }:
  { to: string; icon: React.ReactNode; label: string; collapsed: boolean; count?: number; end?: boolean }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) => (isActive ? "on" : "")}
      title={collapsed ? label : undefined}
    >
      <span className="nav-ic" aria-hidden="true">{icon}</span>
      <span className="side-label nav-l">{label}</span>
      {count !== undefined && <Count value={count} />}
    </NavLink>
  );
}

function Count({ value }: { value: number | undefined }) {
  if (value === undefined) return null;
  return <span className="cnt mono">{value}</span>;
}

function ThemeToggle({ collapsed }: { collapsed: boolean }) {
  const [theme, setTheme] = useState<string>(
    () => document.documentElement.getAttribute("data-theme") ?? "dark"
  );

  function toggle() {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("mendra-theme", next);
    setTheme(next);
  }

  const { t } = useI18n();
  const label = theme === "dark" ? t("nav.switchToLight") : t("nav.switchToDark");

  return (
    <button
      type="button"
      className="btn gh sm"
      onClick={toggle}
      aria-label={label}
      title={collapsed ? label : undefined}
      style={collapsed
        ? { justifyContent: "center", gap: 0, padding: 0 }
        : { justifyContent: "flex-start", gap: 8, padding: "0 6px" }}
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
      <span className="side-label" style={{ fontSize: 12 }}>{theme === "dark" ? t("nav.lightMode") : t("nav.darkMode")}</span>
    </button>
  );
}
