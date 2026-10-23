import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem, FindingListResponse } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

type PackageGroup = {
  pkg_name: string;
  installed_version: string | null;
  fixed_version: string | null;
  findings: FindingListItem[];
  worstSeverityKey: string;
};

export function FindingsScaPage() {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<string | null>(null);
  const [grouped, setGrouped] = useState(true);
  const [page, setPage] = useState(1);
  const pageSize = 50;

  const { status, data, error, reload } = useAsync<FindingListResponse>(
    () => findingsApi.list({
      engine: "SCA",
      severity: severity ?? undefined,
      search: search || undefined,
      page,
      page_size: pageSize,
    }),
    [severity, search, page]
  );

  const groups = useMemo<PackageGroup[]>(() => data ? packageGroups(data.items) : [], [data]);

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("breadcrumb.sca")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("findings.sca.title")}</h1>
          <div className="mu" style={{ fontSize: 13, marginTop: 2 }}>{t("findings.sca.subtitle")}</div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <button type="button" className="btn">{t("findings.sca.exportSbom")}</button>
          <button type="button" className="btn">{t("findings.sca.generatePrs")}</button>
        </div>
      </div>

      <section aria-label="Filters" style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center" }}>
        <label className="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="m20 20-3.5-3.5" />
          </svg>
          <input
            type="search"
            placeholder={t("findings.sca.search")}
            aria-label={t("findings.sca.search")}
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
            {t("findings.sca.byPackage")}
          </button>
          <button type="button" className={!grouped ? "on" : ""} aria-pressed={!grouped} onClick={() => setGrouped(false)}>
            {t("findings.sca.byCve")}
          </button>
        </div>
      </section>

      {status === "loading" && <section className="card"><div className="mu">{t("findings.list.loading")}</div></section>}

      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("findings.sca.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && data && data.items.length === 0 && (
        <section className="card">
          <h2 style={{ marginBottom: 8 }}>{t("findings.sca.noFindings")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{t("findings.sca.noFindingsHint")}</p>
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

function GroupedView({ groups }: { groups: PackageGroup[] }) {
  const { t } = useI18n();
  return (
    <section className="card ftable">
      <div className="scroll">
        <div style={{ minWidth: 900 }}>
          <div className="frow h" style={{ gridTemplateColumns: "180px 180px 1fr 90px 90px" }}>
            <span>{t("findings.sca.headerPackage")}</span>
            <span>{t("findings.sca.headerRange")}</span>
            <span>{t("findings.sca.headerCves")}</span>
            <span>{t("findings.sca.headerWorst")}</span>
            <span>{t("findings.sca.headerCount")}</span>
          </div>
          {groups.map((g) => <PackageRow key={`${g.pkg_name}@${g.installed_version}`} group={g} />)}
        </div>
      </div>
    </section>
  );
}

function PackageRow({ group }: { group: PackageGroup }) {
  const { t, rel } = useI18n();
  const [open, setOpen] = useState(false);
  const sevKey = group.worstSeverityKey.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  return (
    <>
      <button
        type="button"
        className="frow"
        style={{
          gridTemplateColumns: "180px 180px 1fr 90px 90px",
          background: open ? "#151A23" : "transparent",
          border: 0,
          borderBottom: "1px solid #1A212B",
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
        <span className="mono" style={{ fontWeight: 500 }}>{group.pkg_name}</span>
        <span className="mono mu" style={{ fontSize: 12 }}>
          {group.installed_version ?? "—"}
          {group.fixed_version ? ` → ${group.fixed_version}` : ""}
        </span>
        <span className="mono mu" style={{ fontSize: 12 }}>
          {group.findings.slice(0, 3).map((f) => f.rule_id).join(" · ")}
          {group.findings.length > 3 && ` · +${group.findings.length - 3}`}
        </span>
        <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
        <span className="mono">{group.findings.length}</span>
      </button>
      {open && (
        <div style={{ background: "#0D1117", padding: "8px 18px 12px" }}>
          {group.findings.map((f) => {
            const fsevKey = f.severity.toLowerCase();
            const fsevClass = fsevKey === "critical" ? "crit" : fsevKey === "high" ? "high" : fsevKey === "medium" ? "med" : "low";
            return (
              <Link
                key={f.id}
                to={`/hallazgos/${f.id}`}
                className="row"
                style={{ gridTemplateColumns: "90px 160px 1fr 110px 80px", textDecoration: "none" }}
              >
                <span><span className={`sev ${fsevClass}`}>{t(`severity.${fsevKey}`)}</span></span>
                <span className="mono">{f.rule_id}</span>
                <span style={{ fontSize: 12.5 }}>{f.message}</span>
                <span>
                  <span className={patchStateClass(f.patch.state)}>{patchStateLabel(f.patch, t)}</span>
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
        <div style={{ minWidth: 900 }}>
          <div className="frow h">
            <span>{t("findings.sca.headerSeverity")}</span>
            <span>{t("findings.sca.headerCve")}</span>
            <span>{t("findings.sca.headerPackage")}</span>
            <span>{t("findings.sca.headerFinding")}</span>
            <span>{t("findings.sca.headerPatch")}</span>
            <span>{t("findings.sca.headerDetected")}</span>
          </div>
          {items.map((f) => {
            const sevKey = f.severity.toLowerCase();
            const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
            return (
              <Link key={f.id} className="frow" to={`/hallazgos/${f.id}`}>
                <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
                <span className="mono">{f.rule_id}</span>
                <span className="mono">{f.pkg_name ?? "—"}</span>
                <span>
                  <span style={{ fontWeight: 500 }}>{f.message}</span>
                  <br />
                  <span className="mono mu" style={{ fontSize: 12 }}>
                    {f.installed_version ?? "—"}{f.fixed_version ? ` → ${f.fixed_version}` : ""}
                  </span>
                </span>
                <span>
                  <span className={patchStateClass(f.patch.state)}>{patchStateLabel(f.patch, t)}</span>
                </span>
                <span className="mu">{rel(f.created_at)}</span>
              </Link>
            );
          })}
        </div>
      </div>
    </section>
  );
}

function packageGroups(items: FindingListItem[]): PackageGroup[] {
  const map = new Map<string, PackageGroup>();
  for (const f of items) {
    const key = `${f.pkg_name ?? "?"}@${f.installed_version ?? "?"}`;
    const g = map.get(key);
    if (g) {
      g.findings.push(f);
      if (!g.fixed_version && f.fixed_version) g.fixed_version = f.fixed_version;
      if ((SEV_RANK[f.severity] ?? 0) > (SEV_RANK[g.worstSeverityKey] ?? 0)) {
        g.worstSeverityKey = f.severity;
      }
    } else {
      map.set(key, {
        pkg_name: f.pkg_name ?? "—",
        installed_version: f.installed_version,
        fixed_version: f.fixed_version,
        findings: [f],
        worstSeverityKey: f.severity,
      });
    }
  }
  return [...map.values()].sort((a, b) => (SEV_RANK[b.worstSeverityKey] ?? 0) - (SEV_RANK[a.worstSeverityKey] ?? 0));
}

function patchStateClass(state: string): string {
  switch (state) {
    case "validated": return "tag t-ac";
    case "published": return "tag";
    case "proposed":  return "tag t-warn";
    default:          return "tag t-no";
  }
}

function patchStateLabel(patch: FindingListItem["patch"], t: ReturnType<typeof useI18n>["t"]): string {
  if (patch.state === "published" && patch.mr_iid) return `PR #${patch.mr_iid}`;
  if (patch.state === "validated") return `● ${t("patchState.validated")}`;
  if (patch.state === "needs_review") return `? ${t("patchState.needsReview")}`;
  if (patch.state === "proposed") return `◌ ${t("patchState.proposed")}`;
  return t("patchState.none");
}
