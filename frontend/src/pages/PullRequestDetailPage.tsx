import { Link, useParams } from "react-router-dom";
import { pullRequestsApi } from "../api/endpoints";
import type { PullRequestDetail, PullRequestFixItem } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";

export function PullRequestDetailPage() {
  const { t } = useI18n();
  const { iid } = useParams<{ iid: string }>();
  const mrIid = iid ? Number(iid) : NaN;
  const { status, data, error, reload } = useAsync<PullRequestDetail>(
    () => pullRequestsApi.get(mrIid),
    [mrIid]
  );

  if (!Number.isFinite(mrIid)) {
    return <ErrorCard message={t("pullRequests.detail.urlInvalid")} />;
  }
  if (status === "loading") {
    return <section className="card"><div className="mu">{t("pullRequests.loading")}</div></section>;
  }
  if (status === "error" || !data) {
    return <ErrorCard message={error?.message ?? t("pullRequests.detail.cantLoad")} onRetry={reload} />;
  }

  const sevKey = data.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const breakdown = data.severity_breakdown;

  return (
    <>
      <div>
        <div className="crumb">
          <Link to="/dashboard">{t("nav.dashboard")}</Link> /{" "}
          <Link to="/pull-requests">{t("breadcrumb.pullRequests")}</Link> /{" "}
          <span className="mono">#{data.mr_iid}</span>
        </div>
        <h1 style={{ marginTop: 6, maxWidth: 900, lineHeight: 1.3 }}>
          {data.title}{" "}
          <span className="mu mono" style={{ fontWeight: 400 }}>#{data.mr_iid}</span>
        </h1>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 10, alignItems: "center" }}>
          <StateTag state={data.state} />
          <span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span>
          <span className="tag mono">
            {data.fix_count === 1 ? t("pullRequests.oneFix") : t("pullRequests.nFixes", { n: data.fix_count })}
          </span>
          <span className="mu" style={{ fontSize: 13 }}>
            <span className="mono" style={{ color: "var(--text)" }}>mendra-bot</span>
            {" · "}
            <span className="mono">{data.branch_hint}</span>
            {" → "}
            <span className="mono" style={{ color: "var(--text)" }}>main</span>
          </span>
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 20, alignItems: "flex-start" }}>
        <div style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          <section className="card">
            <h2 style={{ marginBottom: 8 }}>{t("pullRequests.detail.summaryHeader")}</h2>
            <p className="mu" style={{ fontSize: 13, maxWidth: 760 }}>
              {data.fix_count === 1
                ? t("pullRequests.detail.summarySingle")
                : t("pullRequests.detail.summaryBatched", {
                    count: data.fix_count,
                    files: data.file_paths.length === 1
                      ? t("pullRequests.detail.filesSingular")
                      : t("pullRequests.detail.filesPlural", { n: data.file_paths.length }),
                    list: data.file_paths.join(", ") || "—",
                  })}
            </p>
          </section>

          <section className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap", marginBottom: 10 }}>
              <h2>{t("pullRequests.detail.includedFixes")}</h2>
              <span className="mu" style={{ fontSize: 12 }}>
                {t("pullRequests.detail.totalCount", { total: data.fix_count })}
              </span>
            </div>
            <div className="scroll">
              <div style={{ minWidth: 760 }}>
                <div className="frow h" style={{ gridTemplateColumns: "100px 110px 1fr 150px 70px" }}>
                  <span>{t("pullRequests.detail.headerSeverity")}</span>
                  <span>{t("pullRequests.detail.headerIdentifier")}</span>
                  <span>{t("pullRequests.detail.headerFix")}</span>
                  <span>{t("pullRequests.detail.headerValidation")}</span>
                  <span>{t("pullRequests.detail.headerConfidence")}</span>
                </div>
                {sortedFixes(data.fixes).map((f) => <FixRow key={f.patch_id} fix={f} />)}
              </div>
            </div>
          </section>
        </div>

        <aside style={{ flex: "1 1 320px", maxWidth: 380, minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          <section className="card">
            {data.state === "opened" && data.check_state === "ok" ? (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, color: "var(--success)", marginBottom: 10 }}>
                  <span className="dot" />
                  {t("pullRequests.detail.readyToReview")}
                </div>
                <ul style={{ listStyle: "none", margin: "0 0 14px", padding: 0, display: "flex", flexDirection: "column", gap: 6, fontSize: 13 }} className="mu">
                  <li>{t("pullRequests.detail.readyChecks")}</li>
                  <li>{t("pullRequests.detail.readyMergeable")}</li>
                  <li>{t("pullRequests.detail.readyApproval")}</li>
                </ul>
                <a className="btn ok w" href={gitlabMrUrl(data.mr_iid)} target="_blank" rel="noreferrer">
                  {t("pullRequests.detail.openInGitlab")}
                </a>
              </>
            ) : data.check_state === "failed" ? (
              <div>
                <div style={{ fontWeight: 600, color: "#FF8CA0", marginBottom: 6 }}>{t("pullRequests.detail.checksFailed")}</div>
                <p className="mu" style={{ fontSize: 13, marginBottom: 10 }}>{t("pullRequests.detail.checksFailedHint")}</p>
                <a className="btn w" href={gitlabMrUrl(data.mr_iid)} target="_blank" rel="noreferrer">
                  {t("pullRequests.detail.openInGitlab")}
                </a>
              </div>
            ) : (
              <a className="btn w" href={gitlabMrUrl(data.mr_iid)} target="_blank" rel="noreferrer">
                {t("pullRequests.detail.openInGitlab")}
              </a>
            )}
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 10 }}>{t("pullRequests.detail.severityPanel")}</h2>
            {(["critical", "high", "medium", "low"] as const).map((k) => {
              const n = breakdown[k];
              if (!n) return null;
              const sc = k === "critical" ? "crit" : k === "high" ? "high" : k === "medium" ? "med" : "low";
              return (
                <div className="imp" key={k}>
                  <span><span className={`sev ${sc}`}>{t(`severity.${k}`)}</span></span>
                  <b className="mono">{n}</b>
                </div>
              );
            })}
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 10 }}>{t("pullRequests.detail.filesModified")}</h2>
            <div style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
              {data.file_paths.map((f) => (<span key={f} className="mono mu">{f}</span>))}
            </div>
          </section>
        </aside>
      </div>
    </>
  );
}

function FixRow({ fix }: { fix: PullRequestFixItem }) {
  const { t } = useI18n();
  const sevKey = fix.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const identifier = fix.cwe || "—";
  const changeLabel = buildChangeLabel(fix);
  return (
    <Link
      to={`/hallazgos/${fix.finding_id}`}
      className="frow"
      style={{ gridTemplateColumns: "100px 110px 1fr 150px 70px", textDecoration: "none" }}
    >
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span className="mono">{identifier}</span>
      <span>
        <span style={{ fontWeight: 500 }}>{changeLabel}</span>
        <br />
        <span className="mono mu" style={{ fontSize: 12 }}>{fix.file_path}</span>
      </span>
      <span style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
        <Badge ok={fix.val01_compiles} label="VAL" />
        <Badge ok={fix.gate02_rule_cleared} label="GATE" />
      </span>
      <span className="mono">{Math.round(fix.confidence * 100)}%</span>
    </Link>
  );
}

function Badge({ ok, label }: { ok: boolean | null; label: string }) {
  if (ok === true) return <span className="tag t-ok" style={{ fontSize: 10, padding: "0 6px" }}>{label} ✓</span>;
  if (ok === false) return <span className="tag t-bad" style={{ fontSize: 10, padding: "0 6px" }}>{label} ✕</span>;
  return <span className="tag" style={{ fontSize: 10, padding: "0 6px" }}>{label} —</span>;
}

function StateTag({ state }: { state: string }) {
  const { t } = useI18n();
  if (state === "merged") return <span className="tag t-merged">✔ {t("pullRequests.stateMerged")}</span>;
  if (state === "closed") return <span className="tag">{t("pullRequests.stateClosed")}</span>;
  return <span className="tag t-ok">● {t("pullRequests.stateOpen")}</span>;
}

function ErrorCard({ message, onRetry }: { message: string; onRetry?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
      <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("pullRequests.detail.cantLoad")}</h2>
      <p className="mu" style={{ fontSize: 13 }}>{message}</p>
      {onRetry && (
        <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={onRetry}>
          {t("common.retry")}
        </button>
      )}
      <div style={{ marginTop: 10 }}>
        <Link className="btn sm gh" to="/pull-requests">{t("pullRequests.detail.backToList")}</Link>
      </div>
    </section>
  );
}

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

function sortedFixes(fixes: PullRequestFixItem[]): PullRequestFixItem[] {
  return [...fixes].sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0));
}

function buildChangeLabel(fix: PullRequestFixItem): string {
  if (fix.pkg_name && fix.installed_version && fix.fixed_version) {
    return `${fix.pkg_name} ${fix.installed_version} → ${fix.fixed_version}`;
  }
  return fix.change_summary || fix.cwe || "security fix";
}

function gitlabMrUrl(iid: number): string {
  return `http://localhost:8929/test/test/-/merge_requests/${iid}`;
}
