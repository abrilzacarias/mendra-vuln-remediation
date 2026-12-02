import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { findingsApi, patchesApi } from "../api/endpoints";
import type { FindingDetail, PatchDetail } from "../api/types";
import { useAsync } from "../api/useAsync";
import { DiffView } from "../components/DiffView";
import { useConfirm } from "../components/ConfirmDialog";
import { CloseButton, DisabledAction, FalsePositiveButton, MergeButton, OverrideButton, ReadyButton, ReopenButton, useCanReview } from "../components/PatchActionButtons";
import { useI18n } from "../i18n";
import { patchStateLabel, patchStateTag } from "../patchState";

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
      <section className="card err">
        <h2 style={{ marginBottom: 6 }}>{t("findingDetail.cantLoad")}</h2>
        <p className="mu" style={{ fontSize: 13 }}>{error?.message ?? t("findingDetail.notFound")}</p>
        <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
      </section>
    );
  }

  const sevKey = data.severity.toLowerCase();
  const sevClass = sevKey === "critical" ? "crit" : sevKey === "high" ? "high" : sevKey === "medium" ? "med" : "low";
  const identifier = data.cwe_id || data.rule_id;
  const latest = data.latest_patch;
  const title = data.cwe_name || data.message;
  const location = data.start_line > 0 ? `${data.file_path}:${data.start_line}` : data.file_path;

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
        <h1 style={{ marginTop: 6, fontSize: 24 }}>{title}</h1>
        {title !== data.message && <p className="mu" style={{ marginTop: 8, maxWidth: 760 }}>{data.message}</p>}
        {data.pkg_name && (
          <div className="mono" style={{ fontSize: 13, marginTop: 8 }}>
            {data.pkg_name}@{data.installed_version}
            {data.fixed_version && (
              <>{" "}<span className="mu">→</span>{" "}<span style={{ color: "var(--success)" }}>{data.fixed_version}</span></>
            )}
          </div>
        )}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12, alignItems: "center" }}>
          <span className={`sev ${sevClass}`}>{t(`severity.${sevKey}`)}</span>
          <span className="tag mono">{identifier}</span>
          <span className="tag">{engineLabel(data.engine, t)}</span>
          {data.false_positive ? (
            <span className="tag t-no">{t("findingDetail.falsePositiveTag")}</span>
          ) : latest && (
            <span className={patchStateTag(latest.state, { draft: latest.mr_draft, duplicate: Boolean(latest.duplicate_of_finding_id) })}>
              {patchStateLabel(latest.state, t, { draft: latest.mr_draft, duplicate: Boolean(latest.duplicate_of_finding_id) })}
            </span>
          )}
        </div>
      </div>

      <ReviewBar finding={data} patch={latest} onDone={reload} />

      <div style={{ display: "flex", flexWrap: "wrap", gap: 20, alignItems: "flex-start" }}>
        <div style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          {latest ? (
            <RemediationSection finding={data} patch={latest} diffMode={diffMode} onToggleDiff={setDiffMode} />
          ) : (
            <section className="card" style={{ borderStyle: "dashed" }}>
              <h2 style={{ marginBottom: data.remediation_skip_reason ? 8 : 0 }}>{t("findingDetail.noPatch")}</h2>
              {data.remediation_skip_reason && (
                <p className="mu" style={{ fontSize: 13, maxWidth: 620 }}>
                  {t(skipReasonDetailKey(data.remediation_skip_reason))}
                </p>
              )}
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

        <aside style={{ flex: "1 1 320px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          <section className="card">
            <dl className="kv">
              <dt>{t("findingDetail.classFile")}</dt>
              <dd className="mono">{location}</dd>
              <dt>{t("findingDetail.classBranch")}</dt>
              <dd className="mono">
                {data.branch ?? "—"}
                {data.target_branch && <> <span className="mu">→</span> {data.target_branch}</>}
              </dd>
              <dt>{t("findingDetail.classRule")}</dt>
              <dd className="mono" style={{ fontSize: 12 }}>{data.rule_id}</dd>
              {latest?.fixed_code && (<><dt>{t("findingDetail.classConfidence")}</dt><dd>{Math.round(latest.confidence * 100)}%</dd></>)}
            </dl>
          </section>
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
  const { t } = useI18n();
  const isDiscarded = (patch.state === "rejected" || patch.state === "discarded") && !patch.duplicate_of_finding_id;
  return (
    <>
      {isDiscarded && patch.discard_reason && (
        <section className="card err">
          <h2 style={{ marginBottom: 6 }}>{t("findingDetail.remediation.discardReason")}</h2>
          <p className="mu" style={{ fontSize: 13, maxWidth: 820 }}>{patch.discard_reason}</p>
        </section>
      )}

      {patch.explanation && (
        <section className="card" id="remediacion">
          <h2 style={{ marginBottom: 8 }}>{t("findingDetail.remediation.title")}</h2>
          <p className="mu" style={{ fontSize: 13, maxWidth: 760, whiteSpace: "pre-wrap" }}>{patch.explanation}</p>
        </section>
      )}

      {patch.fixed_code && <ValidationSummary patch={patch} />}

      {patch.fixed_code && (
      <section>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 10 }}>
          <h2 className="mono" style={{ fontWeight: 500 }}>
            {finding.file_path}
            {patch.unit_start_line > 0 && (
              <span className="mu">
                :{patch.unit_start_line}{patch.unit_end_line > patch.unit_start_line ? `–${patch.unit_end_line}` : ""}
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
          <pre className="code" style={{ padding: "16px 18px", margin: 0, whiteSpace: "pre" }}>
            {patch.fixed_code}
          </pre>
        )}
      </section>
      )}

      {patch.residual_risk && !(patch.state === "discarded" && patch.residual_risk === patch.discard_reason) && (
        <section className="card">
          <h2 style={{ marginBottom: 8 }}>{t("findingDetail.remediation.residualRisk")}</h2>
          <p className="mu" style={{ fontSize: 13, maxWidth: 820 }}>{patch.residual_risk}</p>
        </section>
      )}
    </>
  );
}

/** The single decision the reviewer lands on, surfaced at the top of the page:
 *  see the correction, then approve / discard without hunting through the page. */
function ReviewBar({ finding, patch, onDone }: { finding: FindingDetail; patch: PatchDetail | null; onDone: () => void }) {
  const { t } = useI18n();
  const asFp = finding.false_positive;
  const show = asFp || canMarkFalsePositive(patch) || (patch !== null && hasActions(patch));
  if (!show) return null;
  const review = !asFp && patch?.state === "needs_review";
  return (
    <section className={`card actionbar${review ? " review" : ""}`}>
      {review && <div className="lead">{t("findingDetail.reviewReady")}</div>}
      {asFp ? (
        <FalsePositiveButton findingId={finding.id} marked onDone={onDone} />
      ) : (
        <>
          {patch && <PatchActions patch={patch} onDone={onDone} />}
          {canMarkFalsePositive(patch) && <FalsePositiveButton findingId={finding.id} marked={false} onDone={onDone} />}
        </>
      )}
    </section>
  );
}

function ValidationSummary({ patch }: { patch: PatchDetail }) {
  const { t } = useI18n();
  const checks = [
    { ok: patch.val01_compiles, okKey: "syntaxValid", failKey: "syntaxInvalid", neutralKey: "syntaxPending", error: patch.val01_error ?? undefined },
    { ok: patch.val01_tests_pass, okKey: "testsPass", failKey: "testsFail", neutralKey: "testsPending", error: undefined },
    { ok: patch.gate02_rule_cleared, okKey: "ruleCleared", failKey: "ruleStillFires", neutralKey: "ruleCheckPending", error: undefined },
    { ok: patch.gate02_diff_in_scope, okKey: "diffInScope", failKey: "diffOutScope", neutralKey: "diffCheckPending", error: undefined },
  ];
  const total = checks.length;
  const failed = checks.filter((c) => c.ok === false).length;
  const pending = failed === 0 && checks.some((c) => c.ok === null);
  const state = failed > 0 ? "bad" : pending ? "wait" : "ok";
  const [open, setOpen] = useState(state !== "ok");
  const label =
    failed > 0
      ? t("findingDetail.remediation.checksFailed", { failed, total })
      : pending
        ? t("findingDetail.remediation.checksPending")
        : t("findingDetail.remediation.checksAllPass", { total });
  return (
    <section className="card" aria-label={t("findingDetail.remediation.title")}>
      <div className={`vsum ${state}`}>
        <span className="dot2" aria-hidden="true" />
        <b>{label}</b>
        <button
          type="button"
          className="btn sm gh"
          style={{ marginLeft: "auto" }}
          onClick={() => setOpen(!open)}
          aria-expanded={open}
        >
          {open ? t("findingDetail.remediation.checksHide") : t("findingDetail.remediation.checksDetails")}
        </button>
      </div>
      {open && (
        <div className="vgrid" style={{ marginTop: 14 }}>
          {checks.map((c) => (
            <ValidationTile key={c.okKey} ok={c.ok} okKey={c.okKey} failKey={c.failKey} neutralKey={c.neutralKey} error={c.error} />
          ))}
        </div>
      )}
    </section>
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
        <div style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${okKey}`)}</div>
      </div>
    );
  }
  if (ok === false) {
    return (
      <div className="vi fail">
        <span className="ic">✕</span>
        <div>
          <div style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${failKey}`)}</div>
          {error && <div className="mu mono" style={{ fontSize: 12 }}>{error}</div>}
        </div>
      </div>
    );
  }
  return (
    <div className="vi" style={{ borderColor: "var(--border)", background: "var(--panel-2)" }}>
      <span className="ic" style={{ background: "transparent", borderColor: "var(--border)", color: "var(--muted)" }}>—</span>
      <div className="mu" style={{ fontWeight: 600 }}>{t(`findingDetail.remediation.${neutralKey}`)}</div>
    </div>
  );
}

// RF-GATE-01 skip reasons → a sentence explaining why no patch was attempted.
const SKIP_REASON_DETAIL: Record<string, string> = {
  below_severity_threshold: "findingDetail.skipSeverityDetail",
  low_confidence: "findingDetail.skipConfidenceDetail",
  excluded_path: "findingDetail.skipExcludedPathDetail",
  excluded_rule: "findingDetail.skipExcludedRuleDetail",
  duplicate_location: "findingDetail.skipDuplicateDetail",
};

function skipReasonDetailKey(reason: string): string {
  return SKIP_REASON_DETAIL[reason] ?? "findingDetail.skipUnknownDetail";
}

function engineLabel(engine: string, t: ReturnType<typeof useI18n>["t"]): string {
  if (engine === "semgrep") return t("engine.sast");
  if (engine === "trivy") return t("engine.sca");
  if (engine === "gitleaks") return t("engine.secrets");
  return engine;
}

/** A false-positive verdict only makes sense while no MR is in flight or merged. */
function canMarkFalsePositive(patch: PatchDetail | null): boolean {
  return !patch || !["published", "merged", "validated", "proposed"].includes(patch.state);
}

function hasActions(patch: PatchDetail): boolean {
  if (patch.duplicate_of_finding_id) return true;
  switch (patch.state) {
    case "published":
    case "merged":
    case "closed":       return patch.published_mr_iid !== null;
    case "needs_review": return true;
    case "rejected":
    case "discarded":    return patch.can_fix && Boolean(patch.fixed_code);
    default:             return false;
  }
}

/** The actions on offer follow the patch's lifecycle (RF-VAL-02): every path
 *  that lands code goes through an MR a person acts on. */
function PatchActions({ patch, onDone }: { patch: PatchDetail; onDone: () => void }) {
  const { t } = useI18n();
  const mrIid = patch.published_mr_iid;
  const viewPr = (primary: boolean) =>
    mrIid !== null && (
      <Link className={primary ? "btn pri w" : "btn sm gh"} to={`/pull-requests/${mrIid}`}>
        {t("findingDetail.viewPr", { iid: mrIid })}
      </Link>
    );

  if (patch.duplicate_of_finding_id) {
    return (
      <Link className="btn pri w" to={`/hallazgos/${patch.duplicate_of_finding_id}`}>
        {t("findingDetail.viewOriginal")}
      </Link>
    );
  }

  switch (patch.state) {
    case "published":
      if (mrIid === null) return null;
      return (
        <>
          {patch.mr_draft
            ? <ReadyButton patchId={patch.id} mrIid={mrIid} onDone={onDone} />
            : <MergeButton patchId={patch.id} mrIid={mrIid} onDone={onDone} />}
          <CloseButton patchId={patch.id} mrIid={mrIid} onDone={onDone} />
          {viewPr(false)}
        </>
      );
    case "merged":
      return <>{viewPr(true)}</>;
    case "closed":
      if (mrIid === null) return null;
      return (
        <>
          <ReopenButton patchId={patch.id} mrIid={mrIid} onDone={onDone} />
          {viewPr(false)}
        </>
      );
    case "needs_review":
      return <ReviewActions patchId={patch.id} onDone={onDone} />;
    case "rejected":
    case "discarded":
      return <OverrideButton patchId={patch.id} reason={patch.discard_reason ?? null} onDone={onDone} />;
    default:
      return null;
  }
}

function ReviewActions({ patchId, onDone }: { patchId: string; onDone: () => void }) {
  const { t } = useI18n();
  const canReview = useCanReview();
  const [confirm, dialog] = useConfirm();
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
    const answer = await confirm({
      title: t("findingDetail.discardPatch"),
      body: t("findingDetail.discardConfirm"),
      confirmLabel: t("findingDetail.discardPatch"),
      tone: "danger",
      input: { label: t("findingDetail.discardReasonLabel") },
    });
    if (!answer.ok) return;
    setBusy("discard");
    setError(null);
    try {
      await patchesApi.discard(patchId, answer.value || undefined);
      onDone();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("findingDetail.discardFailed"));
    } finally {
      setBusy(null);
    }
  }

  if (!canReview) {
    return (
      <>
        <DisabledAction label={t("findingDetail.approvePr")} />
        <DisabledAction label={t("findingDetail.discardPatch")} className="btn sm gh" />
      </>
    );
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
        <div className="mu" role="alert" style={{ fontSize: 12, color: "var(--error-text)" }}>
          {error}
        </div>
      )}
      {dialog}
    </>
  );
}

function humanizeEvent(event: string, t: ReturnType<typeof useI18n>["t"]): string {
  const key = `findingDetail.historyEvents.${event}`;
  const translated = t(key);
  // Fall back to the raw event name if the key is missing from the dictionary
  return translated === key ? event.replace(/_/g, " ") : translated;
}
