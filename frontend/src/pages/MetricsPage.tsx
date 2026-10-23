import { useState } from "react";
import { Link } from "react-router-dom";
import { metricsApi } from "../api/endpoints";
import type { KpiValue, MetricsResponse } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";

type Period = "4w" | "12w" | "6mo";

export function MetricsPage() {
  const { t, num } = useI18n();
  const [period, setPeriod] = useState<Period>("12w");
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
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          <div className="seg" role="group" aria-label="Period">
            {(["4w", "12w", "6mo"] as const).map((p) => (
              <button key={p} type="button" className={period === p ? "on" : ""} aria-pressed={period === p} onClick={() => setPeriod(p)}>
                {t(`metrics.period${p === "4w" ? "4w" : p === "12w" ? "12w" : "6mo"}`)}
              </button>
            ))}
          </div>
          <span className="chip">{t("metrics.allBranches")}</span>
          <button type="button" className="btn">{t("metrics.exportCsv")}</button>
        </div>
      </div>

      {status === "loading" && (
        <section className="card"><div className="mu">{t("metrics.loading")}</div></section>
      )}

      {status === "error" && (
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("metrics.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>{t("common.retry")}</button>
        </section>
      )}

      {status === "ok" && data && (
        <>
          <section className="kpis" aria-label="KPIs">
            {data.kpis.map((k) => <KpiCard key={k.key} k={k} />)}
          </section>

          <section className="card">
            <h2 style={{ marginBottom: 6 }}>{t("metrics.breakdown")}</h2>
            <div className="scroll">
              <div className="tr h" style={{ gridTemplateColumns: "1.2fr repeat(5, 1fr)", minWidth: 620 }}>
                <span>{t("metrics.headerType")}</span>
                <span>{t("metrics.headerTp")}</span>
                <span>{t("metrics.headerTn")}</span>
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
                <div key={row.engine} className="tr" style={{ gridTemplateColumns: "1.2fr repeat(5, 1fr)", minWidth: 620 }}>
                  <span style={{ fontWeight: 500 }}>
                    {row.engine}{" "}
                    <span className="mu">· {row.engine === "SAST" ? t("metrics.sastSubtitle") : t("metrics.scaSubtitle")}</span>
                  </span>
                  <span className="mono">{formatPct(row.rule_cleared_proxy_pct, num)}</span>
                  <span className="mono">{formatPct(row.tn_pct ?? null, num)}</span>
                  <span className="mono">{formatPct(row.syntactic_pct, num)}</span>
                  <span className="mono">{formatPct(row.functional_pct, num)}</span>
                  <span className="mono">{formatSeconds(row.median_time_seconds)}</span>
                </div>
              ))}
            </div>
            <p className="mu" style={{ fontSize: 12, marginTop: 12 }}>
              {t("metrics.disclaimer")}
              {" "}
              {t("metrics.sampleNote", {
                sample: data.sample_size === 1 ? "1 patch" : `${data.sample_size} patches`,
                period: t(`metrics.period.${period}`),
              })}
            </p>
          </section>
        </>
      )}
    </>
  );
}

function KpiCard({ k }: { k: KpiValue }) {
  const { t, num } = useI18n();
  const label = t(`metrics.kpis.${k.key}`);
  const captionFromDict = t(`metrics.kpis.caption_${k.key}`);
  // Prefer the backend's own `note` when present (it carries the authoritative
  // denominator explanation); fall back to the i18n caption.
  const caption = k.note || captionFromDict;
  // null means "metric is not computable yet" — render as "—" instead of 0%.
  const value = k.value === null
    ? "—"
    : k.unit === "percent"
      ? `${num(k.value, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`
      : formatSeconds(k.value);
  const counts =
    typeof k.numerator === "number" && typeof k.denominator === "number" && k.denominator > 0
      ? `${k.numerator} / ${k.denominator}`
      : null;
  return (
    <div className="card kpi">
      <span className="lab">{label}</span>
      <span className="big mono">{value}</span>
      {counts && <span className="mu mono" style={{ fontSize: 11 }}>{counts}</span>}
      <span className="mu" style={{ fontSize: 12 }}>{caption}</span>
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
