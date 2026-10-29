import { Link, useParams } from "react-router-dom";
import { pullRequestsApi } from "../api/endpoints";
import type { PullRequestDetail, PullRequestFixItem } from "../api/types";
import { useAsync } from "../api/useAsync";
import { MergeButton, ReadyButton } from "../components/PatchActionButtons";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

export function PullRequestDetailPage() {
  const { t } = useI18n();
  const { iid } = useParams<{ iid: string }>();
  const mrIid = iid ? Number(iid) : NaN;
  const repoState = useRepos();
  const repositoryId = repoState.status === "ready" ? repoState.selected?.id : undefined;
  const { status, data, error, reload } = useAsync<PullRequestDetail>(
    () => pullRequestsApi.get(mrIid, repositoryId),
    [mrIid, repositoryId]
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
  const canAct = data.state === "opened" && data.check_state !== "failed" && data.fixes.length > 0;

  return (
    <>
      <div>
        <div className="crumb">
          <Link to="/dashboard">{t("nav.dashboard")}</Link> /{" "}
          <Link to="/pull-requests">{t("breadcrumb.pullRequests")}</Link> /{" "}
          <span className="mono">#{data.mr_iid}</span>
        </div>
        <h1 style={{ marginTop: 6, maxWidth: 900, lineHeight: 1.3 }}>{data.title}</h1>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10, alignItems: "center" }}>
          <StateTag state={data.state} draft={data.draft} />
          <span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span>
          {data.branch_hint && (
            <span className="mono mu" style={{ fontSize: 13 }}>
              {data.branch_hint}
              {data.target_branch && <> → <span style={{ color: "var(--text)" }}>{data.target_branch}</span></>}
            </span>
          )}
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 20, alignItems: "flex-start" }}>
        <section className="card ftable" style={{ flex: "999 1 520px", minWidth: 0 }}>
          <div className="scroll">
            <div style={{ minWidth: 700 }}>
              <div className="frow h" style={{ gridTemplateColumns: FIX_COLUMNS }}>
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

        <aside className="card" style={{ flex: "1 1 280px", minWidth: 0, display: "flex", flexDirection: "column", gap: 8 }}>
          {data.check_state === "failed" && (
            <div style={{ fontWeight: 600, color: "#FF8CA0" }}>{t("pullRequests.detail.checksFailed")}</div>
          )}
          {canAct && <PrPrimaryAction patchId={data.fixes[0].patch_id} mrIid={data.mr_iid} draft={data.draft} onDone={reload} />}
          {data.web_url && (
            <a className={canAct ? "btn sm gh" : "btn w"} href={data.web_url} target="_blank" rel="noreferrer">
              {t("pullRequests.detail.openInGitlab")}
            </a>
          )}
        </aside>
      </div>
    </>
  );
}

const FIX_COLUMNS = "100px 100px minmax(0, 1fr) 150px 60px";

function FixRow({ fix }: { fix: PullRequestFixItem }) {
  const { t } = useI18n();
  const sevKey = fix.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  return (
    <Link to={`/hallazgos/${fix.finding_id}`} className="frow" style={{ gridTemplateColumns: FIX_COLUMNS, textDecoration: "none" }}>
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span className="mono">{fix.cwe || "—"}</span>
      <span style={{ minWidth: 0 }}>
        <span style={{ fontWeight: 500 }}>{buildChangeLabel(fix)}</span>
        <br />
        <span className="mono mu" style={{ fontSize: 12 }}>{fix.file_path}</span>
      </span>
      <span style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
        <Badge ok={fix.val01_compiles} label={t("pullRequests.detail.badgeCompiles")} />
        <Badge ok={fix.gate02_rule_cleared} label={t("pullRequests.detail.badgeRule")} />
      </span>
      <span className="mono">{Math.round(fix.confidence * 100)}%</span>
    </Link>
  );
}

function Badge({ ok, label }: { ok: boolean | null; label: string }) {
  const cls = ok === true ? "tag t-ok" : ok === false ? "tag t-bad" : "tag t-no";
  const mark = ok === true ? "✓" : ok === false ? "✕" : "—";
  return <span className={cls} style={{ fontSize: 11, padding: "0 6px" }}>{label} {mark}</span>;
}

function StateTag({ state, draft }: { state: string; draft: boolean }) {
  const { t } = useI18n();
  if (state === "merged") return <span className="tag t-merged">{t("pullRequests.stateMerged")}</span>;
  if (state === "closed") return <span className="tag">{t("pullRequests.stateClosed")}</span>;
  if (draft) return <span className="tag t-warn">{t("patchState.publishedDraftLong")}</span>;
  return <span className="tag t-ac">{t("pullRequests.stateOpen")}</span>;
}

function ErrorCard({ message, onRetry }: { message: string; onRetry?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
      <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("pullRequests.detail.cantLoad")}</h2>
      <p className="mu" style={{ fontSize: 13 }}>{message}</p>
      <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
        {onRetry && <button type="button" className="btn sm" onClick={onRetry}>{t("common.retry")}</button>}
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

function PrPrimaryAction({ patchId, mrIid, draft, onDone }: { patchId: string; mrIid: number; draft: boolean; onDone: () => void }) {
  return draft
    ? <ReadyButton patchId={patchId} mrIid={mrIid} onDone={onDone} />
    : <MergeButton patchId={patchId} mrIid={mrIid} onDone={onDone} />;
}
