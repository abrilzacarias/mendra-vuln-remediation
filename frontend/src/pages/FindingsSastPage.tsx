import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem, FindingListResponse } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";
import { FindingsReport } from "../reports/FindingsReport";
import { patchStateLabel, patchStateTag } from "../patchState";

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

type CweGroup = {
  cwe: string;
  cweName: string | null;
  findings: FindingListItem[];
  worstSeverityKey: string;
};

export function FindingsSastPage() {
  const { t } = useI18n();
  const repos = useRepos();
  const repoName = repos.status === "ready" ? repos.selected?.name ?? null : null;
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<string | null>(null);
  const [grouped, setGrouped] = useState(true);
  const [page, setPage] = useState(1);
  const [printing, setPrinting] = useState(false);
  const pageSize = 50;

  const { status, data, error, reload } = useAsync<FindingListResponse>(
    () => findingsApi.list({
      engine: "SAST",
      severity: severity ?? undefined,
      search: search || undefined,
      page,
      page_size: pageSize,
    }),
    [severity, search, page]
  );

  const groups = useMemo<CweGroup[]>(() => data ? cweGroups(data.items) : [], [data]);

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("breadcrumb.sast")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("findings.sast.title")}</h1>
        </div>
        <button type="button" className="btn sm" disabled={status !== "ok"} onClick={() => setPrinting(true)}>
          {t("report.export")}
        </button>
      </div>

      {printing && (
        <FindingsReport engine="SAST" filters={{ severity, search }} repoName={repoName} onClose={() => setPrinting(false)} />
      )}

      <section aria-label="Filters" style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center" }}>
        <label className="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="m20 20-3.5-3.5" />
          </svg>
          <input
            type="search"
            placeholder={t("findings.sast.search")}
            aria-label={t("findings.sast.search")}
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          />
        </label>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }} role="group" aria-label={t("severity.severity")}>
          {([
            { k: "critical", c: "crit" },
            { k: "high", c: "high" },
            { k: "medium", c: "med" },
            { k: "low", c: "low" },
          ] as const).map((s) => {
            const isActive = severity === s.k;
            return (
              <button
                key={s.k}
                type="button"
                className="chip"
                style={isActive ? { borderColor: "var(--accent)", background: "var(--accent-bg)" } : undefined}
                onClick={() => { setSeverity(isActive ? null : s.k); setPage(1); }}
              >
                <span className={`sev ${s.c}`} style={{ border: 0, background: "none", padding: 0 }}>
                  {t(`severity.${s.k}`)}
                </span>
              </button>
            );
          })}
          {severity && (
            <button type="button" className="btn gh sm" onClick={() => { setSeverity(null); setPage(1); }}>
              {t("common.clear")}
            </button>
          )}
        </div>
        <div className="seg" role="group" aria-label="View">
          <button type="button" className={grouped ? "on" : ""} aria-pressed={grouped} onClick={() => setGrouped(true)}>
            {t("findings.sast.byCwe")}
          </button>
          <button type="button" className={!grouped ? "on" : ""} aria-pressed={!grouped} onClick={() => setGrouped(false)}>
            {t("findings.sast.byFinding")}
          </button>
        </div>
      </section>

      {status === "loading" && <section className="card"><div className="mu">{t("findings.list.loading")}</div></section>}

      {status === "error" && (
        <section className="card err">
          <h2 style={{ marginBottom: 6 }}>{t("findings.sast.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && data && data.items.length === 0 && (
        <section className="card">
          <h2>{search || severity ? t("findings.sast.searchEmpty") : t("findings.sast.noFindings")}</h2>
        </section>
      )}

      {status === "ok" && data && data.items.length > 0 && (
        grouped ? <GroupedView groups={groups} /> : <FlatView items={data.items} />
      )}

      {status === "ok" && data && data.total > pageSize && (
        <div className="mu" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, padding: "4px 2px" }}>
          <span style={{ fontSize: 13 }}>
            {t("findings.list.pagination", {
              from: (page - 1) * pageSize + 1,
              to: Math.min(page * pageSize, data.total),
              total: data.total,
            })}
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="btn sm" disabled={page === 1} onClick={() => setPage(page - 1)}>
              {t("findings.list.prev")}
            </button>
            <button type="button" className="btn sm" disabled={page * pageSize >= data.total} onClick={() => setPage(page + 1)}>
              {t("findings.list.next")}
            </button>
          </div>
        </div>
      )}
    </>
  );
}

const GROUP_COLUMNS = "220px 1fr 90px 90px";
const FLAT_COLUMNS = "110px 200px minmax(0, 1fr) 150px 90px";

function GroupedView({ groups }: { groups: CweGroup[] }) {
  const { t } = useI18n();
  return (
    <section className="card ftable">
      <div className="scroll">
        <div style={{ minWidth: 820 }}>
          <div className="frow h" style={{ gridTemplateColumns: GROUP_COLUMNS }}>
            <span>{t("findings.sast.headerCwe")}</span>
            <span>{t("findings.sast.headerRules")}</span>
            <span>{t("findings.sca.headerWorst")}</span>
            <span>{t("findings.sca.headerCount")}</span>
          </div>
          {groups.map((g) => <CweRow key={g.cwe} group={g} />)}
        </div>
      </div>
    </section>
  );
}

function CweRow({ group }: { group: CweGroup }) {
  const { t, rel } = useI18n();
  const [open, setOpen] = useState(false);
  const sevClass = sevToClass(group.worstSeverityKey);
  return (
    <>
      <button
        type="button"
        className="frow"
        style={{
          gridTemplateColumns: GROUP_COLUMNS,
          background: open ? "var(--surface)" : "transparent",
          border: 0,
          borderBottom: "1px solid var(--row-border)",
          width: "100%",
          color: "inherit",
          cursor: "pointer",
          textAlign: "left",
          font: "inherit",
          padding: "12px 18px",
        }}
        onClick={() => setOpen(!open)}
        aria-expanded={open}
      >
        <span style={{ minWidth: 0 }}>
          {group.cweName ? (
            <>
              <span style={{ fontWeight: 500 }}>{group.cweName}</span>
              <span className="mono mu" style={{ display: "block", fontSize: 12 }}>{group.cwe}</span>
            </>
          ) : (
            <span className="mono" style={{ fontWeight: 500 }}>{group.cwe}</span>
          )}
        </span>
        <span className="mono mu" style={{ fontSize: 12 }}>
          {uniqueRules(group.findings).slice(0, 3).join(" · ")}
          {uniqueRules(group.findings).length > 3 && ` · +${uniqueRules(group.findings).length - 3}`}
        </span>
        <span><span className={`sev ${sevClass}`}>{t(`severity.${group.worstSeverityKey.toLowerCase()}`)}</span></span>
        <span className="mono">{group.findings.length}</span>
      </button>
      {open && (
        <div style={{ background: "var(--panel-2)", padding: "8px 18px 12px" }}>
          {group.findings.map((f) => {
            const fsevKey = f.severity.toLowerCase();
            return (
              <Link
                key={f.id}
                to={`/hallazgos/${f.id}`}
                className="row"
                style={{ gridTemplateColumns: "90px 1fr 110px 80px", textDecoration: "none" }}
              >
                <span><span className={`sev ${sevToClass(f.severity)}`}>{t(`severity.${fsevKey}`)}</span></span>
                <span style={{ minWidth: 0 }}>
                  <span style={{ fontSize: 12.5 }}>{f.message}</span>
                  <br />
                  <span className="mono mu" style={{ fontSize: 12 }}>{location(f)}</span>
                </span>
                <span>
                  <span className={patchStateTag(f.patch.state, { draft: f.patch.draft, duplicate: f.patch.duplicate })}>
                    {patchStateLabel(f.patch.state, t, { mrIid: f.patch.mr_iid, draft: f.patch.draft, duplicate: f.patch.duplicate, skipReason: f.remediation_skip_reason })}
                  </span>
                </span>
                <span className="mu">{rel(f.created_at)}</span>
              </Link>
            );
          })}
        </div>
      )}
    </>
  );
}

function FlatView({ items }: { items: FindingListItem[] }) {
  const { t, rel } = useI18n();
  return (
    <section className="card ftable">
      <div className="scroll">
        <div style={{ minWidth: 820 }}>
          <div className="frow h" style={{ gridTemplateColumns: FLAT_COLUMNS }}>
            <span>{t("findings.sca.headerSeverity")}</span>
            <span>{t("findings.sast.headerCwe")}</span>
            <span>{t("findings.sast.headerFinding")}</span>
            <span>{t("findings.sca.headerPatch")}</span>
            <span>{t("findings.sca.headerDetected")}</span>
          </div>
          {items.map((f) => (
            <Link key={f.id} className="frow" to={`/hallazgos/${f.id}`} style={{ gridTemplateColumns: FLAT_COLUMNS }}>
              <span><span className={`sev ${sevToClass(f.severity)}`}>{t(`severity.${f.severity.toLowerCase()}`)}</span></span>
              <span style={{ minWidth: 0 }}>
                {f.cwe_name ? (
                  <>
                    <span style={{ fontWeight: 500 }}>{f.cwe_name}</span>
                    <span className="mono mu" style={{ display: "block", fontSize: 12 }}>{f.cwe_id || f.rule_id}</span>
                  </>
                ) : (
                  <span className="mono">{f.cwe_id || f.rule_id}</span>
                )}
              </span>
              <span style={{ minWidth: 0 }}>
                <span style={{ fontWeight: 500 }}>{f.message}</span>
                <br />
                <span className="mono mu" style={{ fontSize: 12 }}>{location(f)}</span>
              </span>
              <span>
                <span className={patchStateTag(f.patch.state, { draft: f.patch.draft, duplicate: f.patch.duplicate })}>
                  {patchStateLabel(f.patch.state, t, { mrIid: f.patch.mr_iid, draft: f.patch.draft, duplicate: f.patch.duplicate })}
                </span>
              </span>
              <span className="mu">{rel(f.created_at)}</span>
            </Link>
          ))}
        </div>
      </div>
    </section>
  );
}

function sevToClass(severity: string): string {
  const k = severity.toLowerCase();
  return k === "critical" ? "crit" : k === "high" ? "high" : k === "medium" ? "med" : "low";
}

function location(f: FindingListItem): string {
  return `${f.file_path}${f.start_line > 0 ? `:${f.start_line}` : ""}`;
}

function uniqueRules(findings: FindingListItem[]): string[] {
  return [...new Set(findings.map((f) => f.rule_id))];
}

function cweGroups(items: FindingListItem[]): CweGroup[] {
  const map = new Map<string, CweGroup>();
  for (const f of items) {
    const key = f.cwe_id || f.rule_id;
    const g = map.get(key);
    if (g) {
      g.findings.push(f);
      if (!g.cweName && f.cwe_name) g.cweName = f.cwe_name;
      if ((SEV_RANK[f.severity] ?? 0) > (SEV_RANK[g.worstSeverityKey] ?? 0)) {
        g.worstSeverityKey = f.severity;
      }
    } else {
      map.set(key, { cwe: key, cweName: f.cwe_name, findings: [f], worstSeverityKey: f.severity });
    }
  }
  return [...map.values()].sort((a, b) => (SEV_RANK[b.worstSeverityKey] ?? 0) - (SEV_RANK[a.worstSeverityKey] ?? 0));
}
