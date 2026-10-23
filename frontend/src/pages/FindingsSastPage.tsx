import { useState } from "react";
import { Link } from "react-router-dom";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem, FindingListResponse, SastCategoriesResponse, SastCategory } from "../api/types";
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
          <div className="mu" style={{ fontSize: 13, marginTop: 2 }}>{t("findings.sast.subtitle")}</div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <button type="button" className="btn">{t("findings.sast.exportSarif")}</button>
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
          <h2 style={{ marginBottom: 8 }}>{t("findings.sast.noFindings")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{t("findings.sast.noFindingsHint")}</p>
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
  const { t, plural } = useI18n();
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
      <div className="mono" style={{ fontSize: 11, color: "var(--accent-weak)", letterSpacing: ".08em" }}>
        {category.tag}
      </div>
      <h2 style={{ fontSize: 16, margin: "4px 0 8px" }}>{localizedLabel}</h2>
      <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginBottom: 10 }}>
        <span className="mono" style={{ fontSize: 28, fontWeight: 600 }}>{category.total}</span>
        <span className="mu" style={{ fontSize: 12 }}>
          {plural("findings.sast.openFindings", category.total)}
        </span>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>
        {critical > 0 && <span className="sev crit">{critical} {t("severity.critical").toLowerCase()}</span>}
        {high > 0 && <span className="sev high">{high} {t("severity.high").toLowerCase()}</span>}
        {medium > 0 && <span className="sev med">{medium} {t("severity.medium").toLowerCase()}</span>}
        {low > 0 && <span className="sev low">{low} {t("severity.low").toLowerCase()}</span>}
      </div>
      <div className="mu mono" style={{ fontSize: 11 }}>
        {category.cwes.slice(0, 4).join(" · ")}
        {category.cwes.length > 4 && ` · +${category.cwes.length - 4}`}
      </div>
      <div className="mu" style={{ marginTop: 10, fontSize: 12, color: "var(--accent-weak)" }}>
        {expanded ? t("findings.sast.hideFindings") : t("findings.sast.showFindings")}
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
        <h2>{t("findings.sast.drilldownTitle", { label })}</h2>
        <button type="button" className="btn sm gh" onClick={onClose}>{t("findings.sast.close")}</button>
      </div>
      <div className="scroll">
        <div style={{ minWidth: 900 }}>
          <div className="frow h">
            <span>{t("findings.sca.headerSeverity")}</span>
            <span>{t("findings.sca.headerCve")}</span>
            <span>{t("findings.sca.headerFinding")}</span>
            <span>{t("findings.sca.headerFinding")}</span>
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
  const engineLabel = f.engine === "semgrep" ? t("engine.sast") : f.engine === "gitleaks" ? t("engine.secrets") : t("engine.sca");
  const identifier = f.cwe_id || f.rule_id;
  const location = `${f.file_path}${f.start_line > 0 ? `:${f.start_line}` : ""}`;
  const patchClass = patchStateClass(f.patch.state);
  const patchLabel = patchStateLabel(f.patch, t);
  return (
    <Link className="frow" to={`/hallazgos/${f.id}`}>
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span className="mono">{identifier}</span>
      <span className="mono mu">{engineLabel}</span>
      <span>
        <span style={{ fontWeight: 500 }}>{f.message}</span>
        <br />
        <span className="mono mu" style={{ fontSize: 12 }}>{location}</span>
      </span>
      <span>
        <span className={patchClass}>{patchLabel}</span>
      </span>
      <span className="mu">{rel(f.created_at)}</span>
    </Link>
  );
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
