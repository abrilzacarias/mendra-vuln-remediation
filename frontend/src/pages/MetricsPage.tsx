import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { metricsApi } from "../api/endpoints";
import type { KpiValue, MetricsResponse } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";
import { MetricsReport } from "../reports/MetricsReport";

type Period = "4w" | "12w" | "6mo";

export function MetricsPage() {
  const { t, num, plural } = useI18n();
  const repos = useRepos();
  const repoName = repos.status === "ready" ? repos.selected?.name ?? null : null;
  const [period, setPeriod] = useState<Period>("12w");
  const [printing, setPrinting] = useState(false);
  const { status, data, error, reload } = useAsync<MetricsResponse>(() => metricsApi.get(period), [period]);

  return (
    <>
      <div className="top">
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("metrics.breadcrumb")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("metrics.title")}</h1>
        </div>
        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <div className="seg" role="group" aria-label="Period">
            {(["4w", "12w", "6mo"] as const).map((p) => (
              <button key={p} type="button" className={period === p ? "on" : ""} aria-pressed={period === p} onClick={() => setPeriod(p)}>
                {t(`metrics.period${p === "4w" ? "4w" : p === "12w" ? "12w" : "6mo"}`)}
              </button>
            ))}
          </div>
          <button type="button" className="btn sm" disabled={status !== "ok"} onClick={() => setPrinting(true)}>
            {t("report.export")}
          </button>
        </div>
      </div>

      {printing && status === "ok" && data && (
        <MetricsReport data={data} period={period} repoName={repoName} onClose={() => setPrinting(false)} />
      )}

      {status === "loading" && (
        <section className="card"><div className="mu">{t("metrics.loading")}</div></section>
      )}

      {status === "error" && (
        <section className="card err">
          <h2 style={{ marginBottom: 6 }}>{t("metrics.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && data && (
        <>
          <GateFunnel kpis={data.kpis} />

          <section className="kpis" aria-label="KPIs">
            {data.kpis
              .filter((k) => k.key === "median_detection_to_pr")
              .map((k) => <KpiCard key={k.key} k={k} />)}
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 6 }}>{t("metrics.breakdown")}</h2>
            <div className="scroll">
              <div className="tr h" style={{ gridTemplateColumns: "1.2fr repeat(4, 1fr)", minWidth: 620 }}>
                <span>{t("metrics.headerType")}</span>
                <span title={t("metrics.kpis.caption_rule_cleared_proxy_rate")}>{t("metrics.headerTp")}</span>
                <span>{t("metrics.headerSyntax")}</span>
                <span>{t("metrics.headerFunctional")}</span>
                <span>{t("metrics.headerTime")}</span>
              </div>
              {data.breakdown.length === 0 && (
                <div className="tr" style={{ gridTemplateColumns: "1fr" }}>
                  <span className="mu">{t("metrics.noBreakdown")}</span>
                </div>
              )}
              {data.breakdown.map((row) => (
                <div key={row.engine} className="tr" style={{ gridTemplateColumns: "1.2fr repeat(4, 1fr)", minWidth: 620 }}>
                  <span style={{ fontWeight: 500 }}>{row.engine}</span>
                  <span className="mono">{formatPct(row.rule_cleared_proxy_pct, num)}</span>
                  <span className="mono">{formatPct(row.syntactic_pct, num)}</span>
                  <span className="mono">{formatPct(row.functional_pct, num)}</span>
                  <span className="mono">{formatSeconds(row.median_time_seconds)}</span>
                </div>
              ))}
            </div>
            <p className="mu" style={{ fontSize: 12, marginTop: 12 }}>{plural("metrics.sample", data.sample_size)}</p>
          </section>
        </>
      )}
    </>
  );
}

const Chevron = (
  <svg className="ar" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m9 6 6 6-6 6" />
  </svg>
);

// RF-VAL-01 (compile) → GATE-02 (originating rule re-run) → test pass. The gates
// run in this fixed order; the final gate is the published-patch outcome.
const GATES = [
  { key: "syntactic_valid", labelKey: "metrics.gateCompiles" },
  { key: "rule_cleared_proxy_rate", labelKey: "metrics.gateRuleCleared" },
  { key: "functional_adequate", labelKey: "metrics.gateFunctional" },
] as const;

function GateFunnel({ kpis }: { kpis: KpiValue[] }) {
  const { t, num } = useI18n();
  const byKey = (key: string) => kpis.find((k) => k.key === key);
  return (
    <section className="card" aria-label={t("metrics.gatesTitle")}>
      <h2 style={{ marginBottom: 4 }}>{t("metrics.gatesTitle")}</h2>
      <p className="mu" style={{ fontSize: 12.5, marginBottom: 14, maxWidth: 640 }}>{t("metrics.gatesCaption")}</p>
      <div className="gates">
        {GATES.map((g, i) => {
          const k = byKey(g.key);
          const pct = !k || k.value === null ? "—" : `${num(k.value, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`;
          const counts =
            k && typeof k.numerator === "number" && typeof k.denominator === "number" && k.denominator > 0
              ? `${k.numerator} / ${k.denominator}`
              : null;
          const isOut = i === GATES.length - 1;
          return (
            <Fragment key={g.key}>
              <div className={`gate${isOut ? " out" : ""}`} title={k?.note || t(`metrics.kpis.caption_${g.key}`)}>
                <span className="gl">{t(g.labelKey)}</span>
                <b>{pct}</b>
                {counts && <span className="gf">{counts}</span>}
              </div>
              {i < GATES.length - 1 && Chevron}
            </Fragment>
          );
        })}
      </div>
    </section>
  );
}

function KpiCard({ k }: { k: KpiValue }) {
  const { t, num } = useI18n();
  const label = t(`metrics.kpis.${k.key}`);
  const captionFromDict = t(`metrics.kpis.caption_${k.key}`);
  // Prefer the backend's own `note` when present (it carries the authoritative
  // denominator explanation); fall back to the i18n caption.
  const caption = k.note || captionFromDict;
  const pending = k.value === null;
  const value = pending
    ? "—"
    : k.unit === "percent"
      ? `${num(k.value as number, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`
      : formatSeconds(k.value as number);
  const counts =
    typeof k.numerator === "number" && typeof k.denominator === "number" && k.denominator > 0
      ? `${k.numerator} / ${k.denominator}`
      : null;
  return (
    <div className="card kpi">
      <span className="lab" title={caption} style={{ cursor: "help" }}>{label}</span>
      <span className="big mono">{value}</span>
      {pending
        ? <span className="tag t-no" style={{ alignSelf: "flex-start", fontSize: 11 }}>{t("metrics.pending")}</span>
        : counts && <span className="mu mono" style={{ fontSize: 11 }}>{counts}</span>}
    </div>
  );
}

function formatPct(v: number | null, num: ReturnType<typeof useI18n>["num"]): string {
  if (v === null || v === 0) return "—";
  return `${num(v, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`;
}

function formatSeconds(seconds: number): string {
  if (!seconds) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m} min ${s.toString().padStart(2, "0")} s`;
}
