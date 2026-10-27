import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { findingsApi, patchesApi } from "../api/endpoints";
import type { FindingDetail, PatchDetail } from "../api/types";
import { useAsync } from "../api/useAsync";
import { DiffView } from "../components/DiffView";
import { useI18n } from "../i18n";

const Check = (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m5 12 5 5 9-10" />
  </svg>
);

export function FindingDetailPage() {
  const { t, rel } = useI18n();
  const { id = "" } = useParams();
  const [diffMode, setDiffMode] = useState<"side-by-side" | "unified">("side-by-side");
  const { status, data, error, reload } = useAsync<FindingDetail>(() => findingsApi.get(id), [id]);

  if (status === "loading") return <div className="mu">{t("findingDetail.loading")}</div>;
  if (status === "error" || !data) {
    return (
      <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
        <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("findingDetail.cantLoad")}</h2>
        <p className="mu" style={{ fontSize: 13 }}>{error?.message ?? t("findingDetail.notFound")}</p>
        <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
      </section>
    );
  }

  const sevKey = data.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const identifier = data.cwe_id || data.rule_id;
  const latest = data.latest_patch;

  return (
    <>
      <div>
        <div className="crumb">
          <Link to="/dashboard">{t("nav.dashboard")}</Link> /{" "}
          <Link to={data.engine === "trivy" ? "/hallazgos/sca" : "/hallazgos/sast"}>
            {data.engine === "trivy" ? t("breadcrumb.sca") : t("breadcrumb.sast")}
          </Link>{" "}
          / <span className="mono">{identifier}</span>
        </div>
        <h1 style={{ marginTop: 6, fontSize: 24 }}>{data.message}</h1>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10, alignItems: "center" }}>
          <span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span>
          <span className="tag mono">{identifier}</span>
          <span className="tag">{engineLabel(data.engine, t)}</span>
          {latest && <span className="tag t-ac">● {patchStateHuman(latest.state, t)}</span>}
          {latest?.published_mr_iid && (
            <Link to={`/pull-requests/${latest.published_mr_iid}`} className="tag">
              PR #{latest.published_mr_iid} →
            </Link>
          )}
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 20, alignItems: "flex-start" }}>
        <div style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          <section className="card">
            <h2 style={{ marginBottom: 8 }}>{t("findingDetail.description")}</h2>
            <p className="mu" style={{ maxWidth: 760 }}>{data.message}</p>
            {data.pkg_name && (
              <div className="mono" style={{ fontSize: 13, marginTop: 10 }}>
                {data.pkg_name}@{data.installed_version}
                {data.fixed_version && (
                  <>{" "}<span className="mu">→</span>{" "}<span style={{ color: "var(--success)" }}>{data.fixed_version}</span></>
                )}
              </div>
            )}
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 8 }}>{t("findingDetail.location")}</h2>
            <div className="mono" style={{ fontSize: 13 }}>
              {data.file_path}
              {data.start_line > 0 && (
                <span className="mu">
                  {" "}· {t("findingDetail.linesLabel", { start: data.start_line, end: data.end_line || data.start_line })}
                </span>
              )}
            </div>
          </section>

          {latest ? (
            <RemediationSection finding={data} patch={latest} diffMode={diffMode} onToggleDiff={setDiffMode} />
          ) : (
            <section className="card">
              <h2 style={{ marginBottom: 8 }}>{t("findingDetail.noPatch")}</h2>
              <p className="mu" style={{ fontSize: 13 }}>{t("findingDetail.noPatchHint")}</p>
              <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                <button type="button" className="btn sm">{t("findingDetail.generatePatch")}</button>
                <button type="button" className="btn sm gh">{t("findingDetail.markFalsePositive")}</button>
              </div>
            </section>
          )}

          {data.history.length > 0 && (
            <section className="card">
              <h2 style={{ marginBottom: 10 }}>{t("findingDetail.history")}</h2>
              <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
                {data.history.slice(0, 8).map((e, i) => (
                  <div key={i}>
                    <span className="mono mu">{rel(e.created_at)}</span>
                    <br />
                    {humanizeEvent(e.event_type, t)}
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>

        <aside style={{ flex: "1 1 320px", maxWidth: 380, minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          <section className="card">
            <h2 style={{ marginBottom: 12 }}>{t("findingDetail.classification")}</h2>
            <dl className="kv">
              <dt>{t("findingDetail.classSeverity")}</dt>
              <dd><span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span></dd>
              <dt>{t("findingDetail.classIdentifier")}</dt>
              <dd className="mono">{identifier}</dd>
              {data.cwe_name && (<><dt>{t("findingDetail.classCwe")}</dt><dd><span className="mu" style={{ fontSize: 12 }}>{data.cwe_name}</span></dd></>)}
              {latest && (<><dt>{t("findingDetail.classConfidence")}</dt><dd>{Math.round(latest.confidence * 100)}%</dd></>)}
              <dt>{t("findingDetail.classBranch")}</dt>
              <dd className="mono">main</dd>
              <dt>{t("findingDetail.classRule")}</dt>
              <dd className="mono" style={{ fontSize: 12 }}>{data.rule_id}</dd>
            </dl>
          </section>

          {latest && (
            <section className="card">
              <h2 style={{ marginBottom: 8 }}>{t("findingDetail.actions")}</h2>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {latest.published_mr_iid && (
                  <Link className="btn pri w" to={`/pull-requests/${latest.published_mr_iid}`}>
                    {t("findingDetail.viewPr", { iid: latest.published_mr_iid })}
                  </Link>
                )}
                {latest.state === "needs_review" && !latest.published_mr_iid && (
                  <ReviewActions patchId={latest.id} onDone={reload} />
                )}
                <button type="button" className="btn sm gh">{t("findingDetail.regenerate")}</button>
                <button type="button" className="btn sm gh">{t("findingDetail.markFalsePositive")}</button>
                <button type="button" className="btn sm gh">{t("findingDetail.ignore")}</button>
              </div>
            </section>
          )}
        </aside>
      </div>
    </>
  );
}

function RemediationSection({
  finding, patch, diffMode, onToggleDiff,
}: {
  finding: FindingDetail;
  patch: PatchDetail;
  diffMode: "side-by-side" | "unified";
  onToggleDiff: (m: "side-by-side" | "unified") => void;
}) {
  const { t, rel } = useI18n();
  return (
    <>
      <section className="card" id="remediacion" style={{ borderColor: "#3A3578", background: "#12112B" }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 10 }}>
          <h2>{t("findingDetail.remediation.title")}</h2>
          <span className="mu mono" style={{ fontSize: 12 }}>
            {t("findingDetail.remediation.bySubtitle", {
              model: patch.llm_model || "local",
              rel: rel(patch.created_at),
            })}
          </span>
        </div>
        <p className="mu" style={{ fontSize: 13, marginBottom: 12, maxWidth: 760, whiteSpace: "pre-wrap" }}>
          {patch.explanation}
        </p>
      </section>

      <section aria-label={t("findingDetail.remediation.title")} className="vgrid">
        <ValidationTile ok={patch.val01_compiles} okKey="syntaxValid" failKey="syntaxInvalid" neutralKey="syntaxPending" error={patch.val01_error ?? undefined} />
        <ValidationTile ok={patch.val01_tests_pass} okKey="testsPass" failKey="testsFail" neutralKey="testsPending" />
        <ValidationTile ok={patch.gate02_rule_cleared} okKey="ruleCleared" failKey="ruleStillFires" neutralKey="ruleCheckPending" />
        <ValidationTile ok={patch.gate02_diff_in_scope} okKey="diffInScope" failKey="diffOutScope" neutralKey="diffCheckPending" />
      </section>

      <section>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 10 }}>
          <h2>
            {t("findingDetail.remediation.changesIn", { file: finding.file_path })}
            {patch.unit_start_line > 0 && (
              <span className="mu" style={{ fontWeight: 400 }}>
                {" "}· {t("findingDetail.linesLabel", { start: patch.unit_start_line, end: patch.unit_end_line })}
              </span>
            )}
          </h2>
          <div className="seg" role="group">
            <button type="button" className={diffMode === "side-by-side" ? "on" : ""} aria-pressed={diffMode === "side-by-side"} onClick={() => onToggleDiff("side-by-side")}>
              {t("findingDetail.remediation.sideBySide")}
            </button>
            <button type="button" className={diffMode === "unified" ? "on" : ""} aria-pressed={diffMode === "unified"} onClick={() => onToggleDiff("unified")}>
              {t("findingDetail.remediation.unified")}
            </button>
          </div>
        </div>
        {patch.original_unit ? (
          <DiffView
            original={patch.original_unit}
            fixed={patch.fixed_code}
            mode={diffMode}
            startLine={patch.unit_start_line || 1}
          />
        ) : (
          <section className="card" style={{ borderStyle: "dashed" }}>
            <h2 style={{ marginBottom: 6 }}>{t("findingDetail.remediation.diffUnavailable")}</h2>
            <p className="mu" style={{ fontSize: 13, marginBottom: 10 }}>
              {t("findingDetail.remediation.diffUnavailableHint")}
            </p>
            <pre className="code" style={{ padding: "16px 18px", margin: 0, whiteSpace: "pre" }}>
              {patch.fixed_code}
            </pre>
          </section>
        )}
      </section>

      {patch.state === "rejected" && patch.discard_reason && (
        <section className="card">
          <h2 style={{ marginBottom: 8 }}>{t("findingDetail.remediation.discardReason")}</h2>
          <p className="mu" style={{ fontSize: 13, maxWidth: 820 }}>{patch.discard_reason}</p>
        </section>
      )}

      {patch.residual_risk && (
        <section className="card">
          <h2 style={{ marginBottom: 8 }}>{t("findingDetail.remediation.residualRisk")}</h2>
          <p className="mu" style={{ fontSize: 13, maxWidth: 820 }}>{patch.residual_risk}</p>
        </section>
      )}
    </>
  );
}

function ValidationTile({
  ok, okKey, failKey, neutralKey, error,
}: {
  ok: boolean | null;
  okKey: string;
  failKey: string;
  neutralKey: string;
  error?: string;
}) {
  const { t } = useI18n();
  if (ok === true) {
    return (
      <div className="vi">
        <span className="ic">{Check}</span>
        <div>
          <div style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${okKey}`)}</div>
          <div className="mu mono" style={{ fontSize: 12 }}>{t("findingDetail.remediation.syntaxValidSub")}</div>
        </div>
      </div>
    );
  }
  if (ok === false) {
    return (
      <div className="vi" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
        <span className="ic" style={{ background: "#2B1019", borderColor: "#5A1F31", color: "#FF8CA0" }}>✕</span>
        <div>
          <div style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${failKey}`)}</div>
          <div className="mu mono" style={{ fontSize: 12 }}>{error ?? ""}</div>
        </div>
      </div>
    );
  }
  return (
    <div className="vi" style={{ borderColor: "var(--border)", background: "var(--panel-2)" }}>
      <span className="ic" style={{ background: "transparent", borderColor: "var(--border)", color: "var(--muted)" }}>—</span>
      <div>
        <div style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${neutralKey}`)}</div>
      </div>
    </div>
  );
}

function engineLabel(engine: string, t: ReturnType<typeof useI18n>["t"]): string {
  if (engine === "semgrep") return t("engine.sast");
  if (engine === "trivy") return t("engine.sca");
  if (engine === "gitleaks") return t("engine.secrets");
  return engine;
}

function patchStateHuman(state: string, t: ReturnType<typeof useI18n>["t"]): string {
  switch (state) {
    case "validated":    return t("patchState.readyLong");
    case "published":    return t("patchState.publishedLong");
    case "proposed":     return t("patchState.generatingLong");
    case "needs_review": return t("patchState.needsReviewLong");
    case "discarded":    return t("patchState.discardedLong");
    default:             return state;
  }
}

function ReviewActions({ patchId, onDone }: { patchId: string; onDone: () => void }) {
  const { t } = useI18n();
  const [busy, setBusy] = useState<"approve" | "discard" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function approve() {
    setBusy("approve");
    setError(null);
    try {
      await patchesApi.publish(patchId);
      onDone();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("findingDetail.approveFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function discard() {
    if (!window.confirm(t("findingDetail.discardConfirm"))) return;
    setBusy("discard");
    setError(null);
    try {
      await patchesApi.discard(patchId);
      onDone();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("findingDetail.discardFailed"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <button
        type="button"
        className="btn pri w"
        disabled={busy !== null}
        onClick={approve}
      >
        {busy === "approve" ? t("findingDetail.approveInFlight") : t("findingDetail.approvePr")}
      </button>
      <button
        type="button"
        className="btn sm gh"
        disabled={busy !== null}
        onClick={discard}
      >
        {busy === "discard" ? t("findingDetail.discardInFlight") : t("findingDetail.discardPatch")}
      </button>
      {error && (
        <div className="mu" role="alert" style={{ fontSize: 12, color: "#FF8CA0" }}>
          {error}
        </div>
      )}
    </>
  );
}

function humanizeEvent(event: string, t: ReturnType<typeof useI18n>["t"]): string {
  const key = `findingDetail.historyEvents.${event}`;
  const translated = t(key);
  // Fall back to the raw event name if the key is missing from the dictionary
  return translated === key ? event.replace(/_/g, " ") : translated;
}
