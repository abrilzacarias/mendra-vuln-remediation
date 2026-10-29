import { useState } from "react";
import { Link } from "react-router-dom";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem, FindingListResponse, SastCategoriesResponse, SastCategory } from "../api/types";
import { patchStateLabel, patchStateTag } from "../patchState";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";

export function FindingsSastPage() {
  const { t } = useI18n();
  const [openCategory, setOpenCategory] = useState<string | null>(null);
  const { status, data, error, reload } = useAsync<SastCategoriesResponse>(
    () => findingsApi.sastCategories(),
    []
  );

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("breadcrumb.sast")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("findings.sast.title")}</h1>
        </div>
      </div>

      {status === "loading" && (
        <section className="card"><div className="mu">{t("common.loading")}</div></section>
      )}

      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("findings.sast.categoryError")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>
            {t("common.retry")}
          </button>
        </section>
      )}

      {status === "ok" && data && data.total === 0 && (
        <section className="card">
          <h2>{t("findings.sast.noFindings")}</h2>
        </section>
      )}

      {status === "ok" && data && data.total > 0 && (
        <section className="grid" aria-label="OWASP"
          style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 14 }}>
          {data.categories.map((cat) => (
            <CategoryCard
              key={cat.key}
              category={cat}
              expanded={openCategory === cat.key}
              onToggle={() => setOpenCategory(openCategory === cat.key ? null : cat.key)}
            />
          ))}
        </section>
      )}

      {status === "ok" && openCategory && (
        <CategoryDrilldown
          categoryKey={openCategory}
          onClose={() => setOpenCategory(null)}
        />
      )}
    </>
  );
}

function CategoryCard({
  category,
  expanded,
  onToggle,
}: {
  category: SastCategory;
  expanded: boolean;
  onToggle: () => void;
}) {
  const { t } = useI18n();
  const { critical, high, medium, low } = category.severities;
  const localizedLabel = t(`owasp.${category.key}`);
  return (
    <button
      type="button"
      className="card"
      style={{
        textAlign: "left",
        cursor: "pointer",
        borderColor: expanded ? "var(--accent)" : undefined,
        background: expanded ? "#1A1740" : undefined,
      }}
      onClick={onToggle}
      aria-expanded={expanded}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
        <span className="mono" style={{ fontSize: 11, color: "var(--accent-weak)", letterSpacing: ".08em" }}>
          {category.tag}
        </span>
        <span className="mu" aria-hidden="true">{expanded ? "▴" : "▾"}</span>
      </div>
      <h2 style={{ fontSize: 16, margin: "4px 0 8px" }}>{localizedLabel}</h2>
      <div className="mono" style={{ fontSize: 28, fontWeight: 600, marginBottom: 10 }}>{category.total}</div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
        {critical > 0 && <span className="sev crit">{critical} {t("severity.critical").toLowerCase()}</span>}
        {high > 0 && <span className="sev high">{high} {t("severity.high").toLowerCase()}</span>}
        {medium > 0 && <span className="sev med">{medium} {t("severity.medium").toLowerCase()}</span>}
        {low > 0 && <span className="sev low">{low} {t("severity.low").toLowerCase()}</span>}
      </div>
    </button>
  );
}

function CategoryDrilldown({ categoryKey, onClose }: { categoryKey: string; onClose: () => void }) {
  const { t } = useI18n();
  const label = t(`owasp.${categoryKey}`);
  const { status, data } = useAsync<FindingListResponse>(
    () => findingsApi.list({ engine: "SAST", owasp_category: categoryKey, page_size: 50 }),
    [categoryKey]
  );

  return (
    <section className="card ftable" aria-label={label}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "14px 18px", borderBottom: "1px solid #1A212B", gap: 10 }}>
        <h2>{label}</h2>
        <button type="button" className="btn sm gh" onClick={onClose} aria-label={t("findings.sast.close")}>×</button>
      </div>
      <div className="scroll">
        <div style={{ minWidth: 820 }}>
          <div className="frow h" style={{ gridTemplateColumns: SAST_COLUMNS }}>
            <span>{t("findings.sca.headerSeverity")}</span>
            <span>CWE</span>
            <span>{t("findings.sast.headerFinding")}</span>
            <span>{t("findings.sca.headerPatch")}</span>
            <span>{t("findings.sca.headerDetected")}</span>
          </div>
          {status === "loading" && (
            <div className="frow" style={{ gridTemplateColumns: "1fr" }}>
              <span className="mu">{t("findings.sast.drilldownLoading")}</span>
            </div>
          )}
          {status === "ok" && data?.items.map((f) => <Row key={f.id} f={f} />)}
          {status === "ok" && data && data.items.length === 0 && (
            <div className="frow" style={{ gridTemplateColumns: "1fr" }}>
              <span className="mu">{t("findings.sast.drilldownEmpty")}</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function Row({ f }: { f: FindingListItem }) {
  const { t, rel } = useI18n();
  const sevKey = f.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const identifier = f.cwe_id || f.rule_id;
  const location = `${f.file_path}${f.start_line > 0 ? `:${f.start_line}` : ""}`;
  return (
    <Link className="frow" to={`/hallazgos/${f.id}`} style={{ gridTemplateColumns: SAST_COLUMNS }}>
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span className="mono">{identifier}</span>
      <span style={{ minWidth: 0 }}>
        <span style={{ fontWeight: 500 }}>{f.message}</span>
        <br />
        <span className="mono mu" style={{ fontSize: 12 }}>{location}</span>
      </span>
      <span>
        <span className={patchStateTag(f.patch.state, { draft: f.patch.draft, duplicate: f.patch.duplicate })}>
          {patchStateLabel(f.patch.state, t, { mrIid: f.patch.mr_iid, draft: f.patch.draft, duplicate: f.patch.duplicate })}
        </span>
      </span>
      <span className="mu">{rel(f.created_at)}</span>
    </Link>
  );
}

const SAST_COLUMNS = "110px 110px minmax(0, 1fr) 150px 90px";
