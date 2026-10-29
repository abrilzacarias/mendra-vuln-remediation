import { useState } from "react";
import { Link } from "react-router-dom";
import { pullRequestsApi } from "../api/endpoints";
import type { PullRequestSummary } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

type Tab = "opened" | "merged" | "closed";

const TABS: readonly { key: Tab; labelKey: string }[] = [
  { key: "opened", labelKey: "pullRequests.openTab" },
  { key: "merged", labelKey: "pullRequests.mergedTab" },
  { key: "closed", labelKey: "pullRequests.closedTab" },
] as const;

export function PullRequestPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<Tab>("opened");
  const repoState = useRepos();
  const repositoryId = repoState.status === "ready" ? repoState.selected?.id : undefined;
  const { status, data, error, reload } = useAsync<PullRequestSummary[]>(
    () => pullRequestsApi.list(tab, repositoryId),
    [tab, repositoryId]
  );

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("breadcrumb.pullRequests")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("pullRequests.title")}</h1>
        </div>
        <div className="seg" role="tablist" aria-label={t("pullRequests.title")}>
          {TABS.map(({ key, labelKey }) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              className={tab === key ? "on" : ""}
              onClick={() => setTab(key)}
            >
              {t(labelKey)}
            </button>
          ))}
        </div>
      </div>

      {status === "loading" && (
        <section className="card"><div className="mu">{t("pullRequests.loading")}</div></section>
      )}
      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("pullRequests.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && (data?.length ?? 0) === 0 && (
        <section className="card">
          <h2>{t("pullRequests.none")}</h2>
        </section>
      )}

      {status === "ok" && (data?.length ?? 0) > 0 && (
        <section className="card ftable" aria-label={t("pullRequests.title")}>
          <div className="scroll">
            <div style={{ minWidth: 820 }}>
              <div className="frow h" style={{ gridTemplateColumns: "70px 100px 1fr 110px 110px 100px" }}>
                <span>{t("pullRequests.headerMr")}</span>
                <span>{t("pullRequests.headerSeverity")}</span>
                <span>{t("pullRequests.headerTitle")}</span>
                <span>{t("pullRequests.headerFixes")}</span>
                <span>{t("pullRequests.headerChecks")}</span>
                <span>{t("pullRequests.headerState")}</span>
              </div>
              {data!.map((pr) => <Row key={pr.mr_iid ?? pr.patch_id} pr={pr} />)}
            </div>
          </div>
        </section>
      )}
    </>
  );
}

function Row({ pr }: { pr: PullRequestSummary }) {
  const { t } = useI18n();
  const sevKey = pr.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const subtitle = buildSubtitle(pr, t);
  return (
    <Link
      className="frow"
      to={pr.mr_iid ? `/pull-requests/${pr.mr_iid}` : `/pull-requests`}
      style={{ gridTemplateColumns: "70px 100px 1fr 110px 110px 100px" }}
    >
      <span className="mono">{pr.mr_iid ? `#${pr.mr_iid}` : "—"}</span>
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span>
        <span className="mono" style={{ fontSize: 12.5 }}>{pr.title}</span>
        {subtitle && (<><br /><span className="mu" style={{ fontSize: 12 }}>{subtitle}</span></>)}
      </span>
      <span className="mono">
        {pr.fix_count === 1 ? t("pullRequests.oneFix") : t("pullRequests.nFixes", { n: pr.fix_count })}
      </span>
      <span>
        <span className={`tag ${checkTag(pr.check_state)}`}>{t(`pullRequests.${checkKey(pr.check_state)}`)}</span>
      </span>
      <span>
        <span className={`tag ${pr.state === "merged" ? "t-merged" : pr.state === "opened" ? "t-ok" : ""}`}>
          {t(`pullRequests.state${capitalize(pr.state)}`)}
        </span>
      </span>
    </Link>
  );
}

function buildSubtitle(pr: PullRequestSummary, t: ReturnType<typeof useI18n>["t"]): string {
  const parts: string[] = [];
  if (pr.cwes.length === 1) parts.push(pr.cwes[0]);
  else if (pr.cwes.length > 1) parts.push(t("pullRequests.identifiers", { n: pr.cwes.length }));
  if (pr.file_paths.length === 1) parts.push(pr.file_paths[0]);
  else if (pr.file_paths.length > 1) parts.push(t("pullRequests.files", { n: pr.file_paths.length }));
  return parts.join(" · ");
}

function checkTag(state: string): string {
  switch (state) {
    case "ok":      return "t-ok";
    case "running": return "t-ac";
    case "failed":  return "t-bad";
    default:        return "";
  }
}

function checkKey(state: string): string {
  switch (state) {
    case "ok":      return "checksOk";
    case "running": return "checksRunning";
    case "failed":  return "checksFailed";
    default:        return "checksNone";
  }
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}
