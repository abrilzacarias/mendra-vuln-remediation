import type { MetricsResponse } from "../api/types";
import { useI18n } from "../i18n";
import { ReportView, type ReportMeta } from "./ReportView";

type Period = "4w" | "12w" | "6mo";

const GATES = [
  { key: "syntactic_valid", labelKey: "metrics.gateCompiles" },
  { key: "rule_cleared_proxy_rate", labelKey: "metrics.gateRuleCleared" },
  { key: "functional_adequate", labelKey: "metrics.gateFunctional" },
] as const;

type Props = {
  data: MetricsResponse;
  period: Period;
  repoName: string | null;
  onClose: () => void;
};

export function MetricsReport({ data, period, repoName, onClose }: Props) {
  const { t, num, plural, locale } = useI18n();

  const meta: ReportMeta[] = [
    { label: t("report.repository"), value: repoName ?? t("report.allRepositories") },
    { label: t("report.period"), value: data.period_label || t(`metrics.period${period}`) },
    { label: t("report.generatedOn"), value: formatNow(locale) },
    { label: t("metrics.headerType"), value: plural("metrics.sample", data.sample_size) },
  ];

  const kpiByKey = (key: string) => data.kpis.find((k) => k.key === key);

  return (
    <ReportView title={t("report.metricsTitle")} subtitle={repoName} meta={meta} onClose={onClose}>
      <section>
        <h2>{t("metrics.gatesTitle")}</h2>
        <table className="rtable">
          <thead>
            <tr>
              <th>{t("metrics.headerType")}</th>
              <th>%</th>
              <th>n / N</th>
            </tr>
          </thead>
          <tbody>
            {GATES.map((g) => {
              const k = kpiByKey(g.key);
              const pct = !k || k.value === null ? "—" : `${num(k.value, FRAC)}%`;
              const counts =
                k && typeof k.numerator === "number" && typeof k.denominator === "number" && k.denominator > 0
                  ? `${k.numerator} / ${k.denominator}`
                  : "—";
              return (
                <tr key={g.key}>
                  <td>{t(g.labelKey)}</td>
                  <td className="mono">{pct}</td>
                  <td className="mono">{counts}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section>
        <h2>{t("metrics.kpis.median_detection_to_pr")}</h2>
        <p className="mono" style={{ fontSize: 22, margin: 0 }}>
          {formatMedian(kpiByKey("median_detection_to_pr")?.value ?? null)}
        </p>
      </section>

      <section>
        <h2>{t("metrics.breakdown")}</h2>
        <table className="rtable">
          <thead>
            <tr>
              <th>{t("metrics.headerType")}</th>
              <th>{t("metrics.headerTp")}</th>
              <th>{t("metrics.headerSyntax")}</th>
              <th>{t("metrics.headerFunctional")}</th>
              <th>{t("metrics.headerTime")}</th>
            </tr>
          </thead>
          <tbody>
            {data.breakdown.length === 0 && (
              <tr>
                <td colSpan={5} className="report-empty">{t("metrics.noBreakdown")}</td>
              </tr>
            )}
            {data.breakdown.map((row) => (
              <tr key={row.engine}>
                <td style={{ fontWeight: 500 }}>{row.engine}</td>
                <td className="mono">{formatPct(row.rule_cleared_proxy_pct, num)}</td>
                <td className="mono">{formatPct(row.syntactic_pct, num)}</td>
                <td className="mono">{formatPct(row.functional_pct, num)}</td>
                <td className="mono">{formatMedian(row.median_time_seconds)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data.note && <p className="report-empty" style={{ marginTop: 10 }}>{data.note}</p>}
      </section>
    </ReportView>
  );
}

const FRAC: Intl.NumberFormatOptions = { minimumFractionDigits: 1, maximumFractionDigits: 1 };

function formatPct(v: number | null, num: ReturnType<typeof useI18n>["num"]): string {
  if (v === null || v === 0) return "—";
  return `${num(v, FRAC)}%`;
}

function formatMedian(seconds: number | null): string {
  if (!seconds) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m} min ${s.toString().padStart(2, "0")} s`;
}

function formatNow(locale: string): string {
  const bcp47 = locale === "es" ? "es-AR" : "en-US";
  return new Intl.DateTimeFormat(bcp47, { dateStyle: "long", timeStyle: "short" }).format(new Date());
}
