import { Link } from "react-router-dom";
import { dashboardApi } from "../api/endpoints";
import type { DashboardSummary, OpenPrSummary, ScanRunSummary, TrendPoint } from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

export function DashboardPage() {
  const { t } = useI18n();
  const repoState = useRepos();
  const selectedId = repoState.status === "ready" ? repoState.selected?.id : undefined;

  const { status, data, error, reload } = useAsync<DashboardSummary>(
    () => dashboardApi.summary(selectedId),
    [selectedId]
  );

  // Empty state: logged in, no repos connected yet
  if (repoState.status === "ready" && repoState.connected.length === 0) {
    return <EmptyState />;
  }

  if (status === "loading") return <LoadingState />;
  if (status === "error") return <ErrorState message={error.message} onRetry={reload} />;
  if (!data) return null;

  return <DashboardView data={data} />;

  function EmptyState() {
    return (
      <>
        <div className="top"><div><h1>{t("dashboard.title")}</h1></div></div>
        <section className="card" style={{ borderColor: "var(--accent)", background: "#12112B" }}>
          <h2 style={{ marginBottom: 8 }}>{t("repos.addFirst")}</h2>
          <p className="mu" style={{ fontSize: 13, marginBottom: 14 }}>
            {t("repos.addSubtitle")}
          </p>
          <a className="btn pri" href="/repositories/add">
            {t("repos.connect")} →
          </a>
        </section>
      </>
    );
  }

  function LoadingState() {
    return (
      <>
        <div className="top"><div><h1>{t("dashboard.title")}</h1></div></div>
        <section className="card"><div className="mu">{t("common.loading")}</div></section>
      </>
    );
  }

  function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
    return (
      <>
        <div className="top"><div><h1>{t("dashboard.title")}</h1></div></div>
        <section className="card" style={{ borderColor: "#5A1F31", background: "#1A0E14" }}>
          <h2 style={{ color: "#FF8CA0", marginBottom: 6 }}>{t("common.error")}</h2>
          <p className="mu" style={{ fontSize: 13 }}>{message}</p>
          <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={onRetry}>
            {t("common.retry")}
          </button>
        </section>
      </>
    );
  }
}

function DashboardView({ data }: { data: DashboardSummary }) {
  const { t, rel, num } = useI18n();
  const sev = data.open_findings;
  const total = data.open_findings_total || 1;

  return (
    <>
      <div className="top">
        <div>
          <h1>{t("dashboard.title")}</h1>
          <LastScanLine last={data.last_scan} />
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <Link className="btn" to="/metricas">{t("dashboard.viewMetrics")}</Link>
          <button type="button" className="btn pri">{t("dashboard.scanNow")}</button>
        </div>
      </div>

      <section aria-label={t("dashboard.title")} className="grid"
        style={{ gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))" }}>
        <HealthCard score={data.health_score} delta={data.health_score_delta_30d} />
        <PrCard count={data.open_pr_count} breakdown={data.pr_check_breakdown} />
        <ResolvedCard resolved={data.resolved_30d} medianSeconds={data.median_detection_to_pr_seconds} />
      </section>

      <section aria-label={t("dashboard.sevSectionTotal", { total: data.open_findings_total })} className="card">
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 14 }}>
          <h2>
            {t("dashboard.sevSectionTotal", { total: num(data.open_findings_total) })}
          </h2>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Link className="btn sm" to="/hallazgos/sca">{t("dashboard.viewSca")}</Link>
            <Link className="btn sm" to="/hallazgos/sast">{t("dashboard.viewSast")}</Link>
          </div>
        </div>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12 }}>
          <SevTile cls="crit" labelKey="severity.critical" value={sev.critical} hintKey="dashboard.slaCrit" to="/hallazgos/sca" color="var(--crit)" />
          <SevTile cls="high" labelKey="severity.high"     value={sev.high}     hintKey="dashboard.slaHigh" to="/hallazgos/sca" color="var(--high)" />
          <SevTile cls="med"  labelKey="severity.medium"   value={sev.medium}   hintKey="dashboard.slaMed"  to="/hallazgos/sca" color="var(--med)" />
          <SevTile cls="low"  labelKey="severity.low"      value={sev.low}      hintKey="dashboard.slaLow"  to="/hallazgos/sca" color="var(--low)" />
        </div>
        <div style={{ display: "flex", height: 8, borderRadius: 4, overflow: "hidden", marginTop: 16, gap: 2 }}
          role="img" aria-label={t("dashboard.sevSectionTotal", { total: data.open_findings_total })}>
          <i style={{ width: `${(sev.critical / total) * 100}%`, background: "#FF6B86" }} />
          <i style={{ width: `${(sev.high / total) * 100}%`, background: "#FFA94D" }} />
          <i style={{ width: `${(sev.medium / total) * 100}%`, background: "#F2D24B" }} />
          <i style={{ width: `${(sev.low / total) * 100}%`, background: "#6AB0FF" }} />
        </div>
        <div className="mu" style={{ fontSize: 12, marginTop: 8 }}>
          {t("dashboard.sastSca", { sast: data.sast_count, sca: data.sca_count })}
        </div>
      </section>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 16, alignItems: "stretch" }}>
        <TrendCard points={data.trend_30d} />
        <OpenPrsCard prs={data.open_prs} />
      </div>

      <PipelineActivityCard runs={data.recent_runs} />
    </>
  );

  function LastScanLine({ last }: { last: ScanRunSummary | null }) {
    if (!last) return <div className="mu" style={{ fontSize: 13, marginTop: 2 }}>{t("dashboard.noScans")}</div>;
    return (
      <div className="mu" style={{ fontSize: 13, marginTop: 2 }}>
        {t("dashboard.lastScan", {
          rel: rel(last.started_at),
          branch: last.branch,
          commit: last.commit_sha.slice(0, 7),
        })}
      </div>
    );
  }
}

// ── sub-components ─────────────────────────────────────────────────────

function HealthCard({ score, delta }: { score: number; delta: number }) {
  const { t } = useI18n();
  const dash = (score / 100) * 238.8;
  const labelKey = score >= 85 ? "dashboard.healthExcellent"
                 : score >= 70 ? "dashboard.healthGood"
                 : score >= 50 ? "dashboard.healthWarn"
                 : "dashboard.healthBad";
  return (
    <div className="card" style={{ display: "flex", gap: 18, alignItems: "center" }}>
      <svg width="92" height="92" viewBox="0 0 92 92" role="img" aria-label={t("dashboard.healthLabel")} style={{ flex: "none" }}>
        <circle cx="46" cy="46" r="38" fill="none" stroke="#1B222D" strokeWidth="9" />
        <circle cx="46" cy="46" r="38" fill="none" stroke="#3FD08E" strokeWidth="9" strokeLinecap="round"
          strokeDasharray={`${dash} ${238.8 - dash}`} transform="rotate(-90 46 46)" />
        <text x="46" y="52" textAnchor="middle" fontFamily="IBM Plex Sans" fontSize="24" fontWeight="600" fill="#E7EBF1">
          {score}
        </text>
      </svg>
      <div>
        <div className="lab">{t("dashboard.healthLabel")}</div>
        <div style={{ fontSize: 18, fontWeight: 600, marginTop: 2 }}>{t(labelKey)}</div>
        <div className="mono" style={{ fontSize: 12, color: "var(--success)", marginTop: 2 }}>
          {t(delta >= 0 ? "dashboard.deltaUp" : "dashboard.deltaDown", { amount: Math.abs(delta) })}
        </div>
      </div>
    </div>
  );
}

function PrCard({ count, breakdown }: { count: number; breakdown: Record<string, number> }) {
  const { t } = useI18n();
  const ok = breakdown.ok ?? 0;
  const running = breakdown.running ?? 0;
  const failed = breakdown.failed ?? 0;
  return (
    <Link className="card" to="/pull-requests" style={{ display: "flex", flexDirection: "column", gap: 6, textDecoration: "none" }}>
      <div className="lab">{t("dashboard.openPrs")}</div>
      <div style={{ fontSize: 34, fontWeight: 600, lineHeight: 1.1 }}>{count}</div>
      <div className="mu" style={{ fontSize: 12 }}>
        {count === 0
          ? t("dashboard.openPrsNone")
          : t("dashboard.openPrsBreakdown", { ok, running, failed })}
      </div>
    </Link>
  );
}

function ResolvedCard({ resolved, medianSeconds }: { resolved: number; medianSeconds: number | null }) {
  const { t } = useI18n();
  return (
    <Link className="card" to="/metricas" style={{ display: "flex", flexDirection: "column", gap: 6, textDecoration: "none" }}>
      <div className="lab">{t("dashboard.resolved")}</div>
      <div style={{ fontSize: 34, fontWeight: 600, lineHeight: 1.1, color: "var(--success)" }}>{resolved}</div>
      <div className="mu" style={{ fontSize: 12 }}>
        {t("dashboard.medianLabel", { time: formatDuration(medianSeconds) })}
      </div>
    </Link>
  );
}

function SevTile({ cls, labelKey, value, hintKey, to, color }: {
  cls: string; labelKey: string; value: number; hintKey: string; to: string; color: string;
}) {
  const { t } = useI18n();
  return (
    <Link className={`sevtile ${cls}`} to={to}>
      <span className="lab" style={{ color }}>{t(labelKey)}</span>
      <b>{value}</b>
      <span className="mu" style={{ fontSize: 12 }}>{t(hintKey)}</span>
    </Link>
  );
}

function TrendCard({ points }: { points: TrendPoint[] }) {
  const { t, shortDate } = useI18n();
  if (!points.length) {
    return (
      <section className="card" style={{ flex: "1 1 420px", minWidth: 0 }} aria-label={t("dashboard.trend30d")}>
        <h2>{t("dashboard.trend30d")}</h2>
        <div className="mu" style={{ fontSize: 12 }}>{t("dashboard.trendInsufficient")}</div>
      </section>
    );
  }

  const max = Math.max(...points.map((p) => p.open_findings), 1);
  const min = Math.min(...points.map((p) => p.open_findings));
  const xStart = 36, xEnd = 504, yTop = 12, yBottom = 142;
  const step = points.length > 1 ? (xEnd - xStart) / (points.length - 1) : 0;
  const scaleY = (v: number) => max === min ? (yTop + yBottom) / 2 : yBottom - ((v - min) / (max - min)) * (yBottom - yTop);
  const coords = points.map((p, i) => `${xStart + i * step},${scaleY(p.open_findings)}`);
  const first = points[0].open_findings;
  const last = points[points.length - 1].open_findings;
  const delta = last - first;
  const pct = first ? Math.round((delta / first) * 100) : 0;
  const subtitle = delta === 0
    ? t("dashboard.trendFlat", { n: last })
    : delta < 0
      ? t("dashboard.trendDown", { from: first, to: last, pct })
      : t("dashboard.trendUp", { from: first, to: last, pct: Math.abs(pct) });

  return (
    <section className="card" style={{ flex: "1 1 420px", minWidth: 0 }} aria-label={t("dashboard.trend30d")}>
      <h2>{t("dashboard.trend30d")}</h2>
      <div className="mu" style={{ fontSize: 12, margin: "2px 0 8px" }}>{subtitle}</div>
      <svg viewBox="0 0 540 170" width="100%" role="img">
        <g stroke="#1E2530" strokeWidth="1">
          <line x1={xStart} y1={yTop} x2={xEnd} y2={yTop} />
          <line x1={xStart} y1={(yTop + yBottom) / 2} x2={xEnd} y2={(yTop + yBottom) / 2} />
          <line x1={xStart} y1={yBottom} x2={xEnd} y2={yBottom} />
        </g>
        <g fontFamily="JetBrains Mono" fontSize="10" fill="#93A0B3">
          <text x="28" y={yTop + 3} textAnchor="end">{max}</text>
          <text x="28" y={(yTop + yBottom) / 2 + 3} textAnchor="end">{Math.round((max + min) / 2)}</text>
          <text x="28" y={yBottom + 3} textAnchor="end">{min}</text>
          <text x={xStart} y="162" textAnchor="middle">{shortDate(points[0].date)}</text>
          <text x={xEnd} y="162" textAnchor="middle">{shortDate(points[points.length - 1].date)}</text>
        </g>
        <polygon points={`${coords.join(" ")} ${xEnd},${yBottom} ${xStart},${yBottom}`} fill="#8E84F7" fillOpacity=".12" />
        <polyline points={coords.join(" ")} fill="none" stroke="#8E84F7" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" />
        <circle cx={xEnd} cy={scaleY(last)} r="4" fill="#8E84F7" />
        <text x={xEnd - 6} y={scaleY(last) - 10} textAnchor="end" fontFamily="JetBrains Mono" fontSize="11" fill="#E7EBF1">{last}</text>
      </svg>
    </section>
  );
}

function OpenPrsCard({ prs }: { prs: OpenPrSummary[] }) {
  const { t, rel } = useI18n();
  return (
    <section className="card" style={{ flex: "1 1 420px", minWidth: 0 }} aria-label={t("dashboard.openPrsCard")}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 6 }}>
        <h2>{t("dashboard.openPrsCard")}</h2>
        <Link className="mu" to="/pull-requests" style={{ fontSize: 13 }}>{t("common.seeAllArrow")}</Link>
      </div>
      {prs.length === 0 ? (
        <div className="mu" style={{ fontSize: 13, padding: "16px 0" }}>{t("dashboard.openPrsEmpty")}</div>
      ) : (
        prs.map((pr) => (
          <Link
            key={pr.patch_id}
            className="row"
            to={pr.mr_iid ? `/pull-requests/${pr.mr_iid}` : "/pull-requests"}
            style={{ gridTemplateColumns: "56px 1fr auto", textDecoration: "none" }}
          >
            <span className="mono mu">{pr.mr_iid ? `#${pr.mr_iid}` : "—"}</span>
            <span>
              <span className="mono" style={{ fontSize: 12.5 }}>{pr.title}</span>
              <br />
              <span className="mu" style={{ fontSize: 12 }}>
                {pr.cwe ?? ""}{pr.cwe ? " · " : ""}{rel(pr.detected_label.startsWith("hace") ? null : null) || pr.detected_label}
              </span>
            </span>
            <span className={`tag ${checkTagClass(pr.check_state)}`}>{t(`pullRequests.${checkKey(pr.check_state)}`)}</span>
          </Link>
        ))
      )}
    </section>
  );
}

function PipelineActivityCard({ runs }: { runs: ScanRunSummary[] }) {
  const { t, plural } = useI18n();
  return (
    <section className="card" aria-label={t("dashboard.pipelineActivity")}>
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 6 }}>
        <h2>{t("dashboard.pipelineActivity")}</h2>
        <span className="mu" style={{ fontSize: 12 }}><span className="dot" />{t("dashboard.jobsQueued")}</span>
      </div>
      {runs.length === 0 ? (
        <div className="mu" style={{ fontSize: 13, padding: "16px 0" }}>{t("dashboard.noRuns")}</div>
      ) : (
        <div className="scroll">
          <div style={{ minWidth: 640 }}>
            <div className="row lab" style={{ padding: "6px 0", gridTemplateColumns: "70px 1fr 80px 230px 80px" }}>
              <span>{t("dashboard.pipelineHeaderExecution")}</span>
              <span>{t("dashboard.pipelineHeaderEvent")}</span>
              <span>{t("dashboard.pipelineHeaderBranch")}</span>
              <span>{t("dashboard.pipelineHeaderResult")}</span>
              <span style={{ textAlign: "right" }}>{t("dashboard.pipelineHeaderDuration")}</span>
            </div>
            {runs.map((r) => (
              <div key={r.id} className="row" style={{ gridTemplateColumns: "70px 1fr 80px 230px 80px" }}>
                <span className="mono">#{r.id.slice(0, 7)}</span>
                <span>push <span className="mono mu">{r.commit_sha.slice(0, 7)}</span></span>
                <span className="mono">{r.branch}</span>
                <span><span className={`tag ${runTagClass(r)}`}>{runTagLabel(r, t, plural)}</span></span>
                <span className="mono mu" style={{ textAlign: "right" }}>{r.duration_label}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

// ── helpers ────────────────────────────────────────────────────────────

function formatDuration(seconds: number | null): string {
  if (seconds == null) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m} min ${s.toString().padStart(2, "0")} s`;
}

function checkTagClass(state: string): string {
  switch (state) {
    case "ok": return "t-ok";
    case "running": return "t-ac";
    case "failed": return "t-bad";
    default: return "";
  }
}

function checkKey(state: string): string {
  switch (state) {
    case "ok": return "checksOk";
    case "running": return "checksRunning";
    case "failed": return "checksFailed";
    default: return "checksNone";
  }
}

function runTagClass(r: ScanRunSummary): string {
  if (r.status === "failed") return "t-bad";
  if (r.finding_count > 0) return "t-warn";
  return "t-ok";
}

function runTagLabel(
  r: ScanRunSummary,
  t: ReturnType<typeof useI18n>["t"],
  plural: ReturnType<typeof useI18n>["plural"],
): string {
  if (r.status === "failed") return t("dashboard.runResultFailed");
  if (r.finding_count === 0) return t("dashboard.runResultClean");
  return plural("dashboard.runResultFound", r.finding_count);
}
