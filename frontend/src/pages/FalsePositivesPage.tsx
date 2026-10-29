import { Link } from "react-router-dom";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem, FindingListResponse } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

const COLUMNS = "110px 110px minmax(0, 1fr) 90px";

/** The only way back to findings a reviewer ruled out: they leave every open
 *  list, and later scans of the same code are muted (RF-GATE-01). */
export function FalsePositivesPage() {
  const { t } = useI18n();
  const repoState = useRepos();
  const repositoryId = repoState.status === "ready" ? repoState.selected?.id : undefined;
  const { status, data, error, reload } = useAsync<FindingListResponse>(
    () => findingsApi.list({ false_positives: true, repository_id: repositoryId, page_size: 100 }),
    [repositoryId]
  );

  return (
    <>
      <div>
        <div className="crumb">
          <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("nav.falsePositives")}
        </div>
        <h1 style={{ marginTop: 2 }}>{t("nav.falsePositives")}</h1>
      </div>

      {status === "loading" && <section className="card"><div className="mu">{t("common.loading")}</div></section>}

      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && data && data.items.length === 0 && (
        <section className="card" style={{ borderStyle: "dashed" }}>
          <h2>{t("falsePositives.none")}</h2>
        </section>
      )}

      {status === "ok" && data && data.items.length > 0 && (
        <section className="card ftable">
          <div className="scroll">
            <div style={{ minWidth: 640 }}>
              <div className="frow h" style={{ gridTemplateColumns: COLUMNS }}>
                <span>{t("findings.sca.headerSeverity")}</span>
                <span>CWE</span>
                <span>{t("findings.sast.headerFinding")}</span>
                <span>{t("findings.sca.headerDetected")}</span>
              </div>
              {data.items.map((f) => <Row key={f.id} f={f} />)}
            </div>
          </div>
        </section>
      )}
    </>
  );
}

function Row({ f }: { f: FindingListItem }) {
  const { t, rel } = useI18n();
  const sevKey = f.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const location = `${f.file_path}${f.start_line > 0 ? `:${f.start_line}` : ""}`;
  return (
    <Link className="frow" to={`/hallazgos/${f.id}`} style={{ gridTemplateColumns: COLUMNS }}>
      <span><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></span>
      <span className="mono">{f.cwe_id || f.rule_id}</span>
      <span style={{ minWidth: 0 }}>
        <span style={{ fontWeight: 500 }}>{f.message}</span>
        <br />
        <span className="mono mu" style={{ fontSize: 12 }}>{location}</span>
      </span>
      <span className="mu">{rel(f.created_at)}</span>
    </Link>
  );
}
