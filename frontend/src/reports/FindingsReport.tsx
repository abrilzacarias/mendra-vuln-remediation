import { useEffect, useState } from "react";
import { findingsApi } from "../api/endpoints";
import type { FindingListItem } from "../api/types";
import { useI18n } from "../i18n";
import { patchStateLabel } from "../patchState";
import { ReportView, SeveritySummary, severityClass, type ReportMeta } from "./ReportView";

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

type Props = {
  engine: "SAST" | "SCA";
  filters: { severity: string | null; search: string };
  repoName: string | null;
  onClose: () => void;
};

export function FindingsReport({ engine, filters, repoName, onClose }: Props) {
  const { t, shortDate, locale } = useI18n();
  const [items, setItems] = useState<FindingListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetchAll(engine, filters)
      .then((all) => {
        if (!cancelled) setItems(all);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [engine, filters.severity, filters.search]);

  const loading = items === null && error === null;
  const counts = items ? severityCounts(items) : {};

  const meta: ReportMeta[] = [
    { label: t("report.repository"), value: repoName ?? t("report.allRepositories") },
    { label: t("report.generatedOn"), value: formatNow(locale) },
    {
      label: t("severity.severity"),
      value: filters.severity ? t(`severity.${filters.severity}`) : t("report.all"),
    },
    { label: t("report.search"), value: filters.search || t("report.none") },
    { label: t("report.totalFindings"), value: String(items?.length ?? 0) },
  ];

  const title = engine === "SAST" ? t("report.sastTitle") : t("report.scaTitle");

  return (
    <ReportView title={title} subtitle={repoName} meta={meta} onClose={onClose} loading={loading}>
      {error && <p className="report-empty">{error}</p>}
      {items && items.length === 0 && <p className="report-empty">{t("findings.sast.noFindings")}</p>}
      {items && items.length > 0 && (
        <>
          <section>
            <h2>{t("report.summary")}</h2>
            <SeveritySummary counts={counts} />
          </section>
          <section>
            <h2>{t("metrics.breakdown")}</h2>
            {engine === "SAST" ? (
              <SastTable groups={cweGroups(items)} shortDate={shortDate} />
            ) : (
              <ScaTable groups={packageGroups(items)} shortDate={shortDate} />
            )}
          </section>
        </>
      )}
    </ReportView>
  );
}

type ShortDate = ReturnType<typeof useI18n>["shortDate"];

function SastTable({ groups, shortDate }: { groups: CweGroup[]; shortDate: ShortDate }) {
  const { t } = useI18n();
  return (
    <table className="rtable">
      <thead>
        <tr>
          <th>{t("findings.sca.headerSeverity")}</th>
          <th>{t("findings.sast.headerCwe")}</th>
          <th>{t("findings.sast.headerFinding")}</th>
          <th>{t("findings.sca.headerPatch")}</th>
          <th>{t("findings.sca.headerDetected")}</th>
        </tr>
      </thead>
      <tbody>
        {groups.map((g) => (
          <ReportRows key={g.cwe} findings={g.findings} shortDate={shortDate} label={g.cweName || g.cwe} />
        ))}
      </tbody>
    </table>
  );
}

function ScaTable({ groups, shortDate }: { groups: PackageGroup[]; shortDate: ShortDate }) {
  const { t } = useI18n();
  return (
    <table className="rtable">
      <thead>
        <tr>
          <th>{t("findings.sca.headerSeverity")}</th>
          <th>{t("findings.sca.headerPackage")}</th>
          <th>{t("findings.sca.headerFinding")}</th>
          <th>{t("findings.sca.headerPatch")}</th>
          <th>{t("findings.sca.headerDetected")}</th>
        </tr>
      </thead>
      <tbody>
        {groups.map((g) => (
          <ReportRows
            key={`${g.pkg_name}@${g.installed_version}`}
            findings={g.findings}
            shortDate={shortDate}
            label={`${g.pkg_name}${g.installed_version ? ` ${g.installed_version}` : ""}${g.fixed_version ? ` → ${g.fixed_version}` : ""}`}
          />
        ))}
      </tbody>
    </table>
  );
}

function ReportRows({ findings, shortDate, label }: { findings: FindingListItem[]; shortDate: ShortDate; label: string }) {
  const { t } = useI18n();
  return (
    <>
      {findings.map((f) => (
        <tr key={f.id}>
          <td><span className={`sev ${severityClass(f.severity)}`}>{t(`severity.${f.severity.toLowerCase()}`)}</span></td>
          <td className="mono" style={{ fontSize: 11.5 }}>{label}</td>
          <td>
            {f.message}
            <br />
            <span className="mono" style={{ fontSize: 11 }}>{f.file_path}{f.start_line > 0 ? `:${f.start_line}` : ""}</span>
          </td>
          <td style={{ fontSize: 11.5 }}>
            {patchStateLabel(f.patch.state, t, {
              mrIid: f.patch.mr_iid,
              draft: f.patch.draft,
              duplicate: f.patch.duplicate,
              skipReason: f.remediation_skip_reason,
            })}
          </td>
          <td className="mono" style={{ fontSize: 11.5, whiteSpace: "nowrap" }}>{shortDate(f.created_at)}</td>
        </tr>
      ))}
    </>
  );
}

// ── data ─────────────────────────────────────────────────────────────────────

async function fetchAll(engine: "SAST" | "SCA", filters: { severity: string | null; search: string }): Promise<FindingListItem[]> {
  const pageSize = 100;
  const all: FindingListItem[] = [];
  for (let page = 1; page <= 50; page++) {
    const resp = await findingsApi.list({
      engine,
      severity: filters.severity ?? undefined,
      search: filters.search || undefined,
      page,
      page_size: pageSize,
    });
    all.push(...resp.items);
    if (all.length >= resp.total || resp.items.length < pageSize) break;
  }
  return all;
}

function severityCounts(items: FindingListItem[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const f of items) {
    const key = f.severity.toUpperCase();
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}

type CweGroup = { cwe: string; cweName: string | null; findings: FindingListItem[]; worst: string };

function cweGroups(items: FindingListItem[]): CweGroup[] {
  const map = new Map<string, CweGroup>();
  for (const f of items) {
    const key = f.cwe_id || f.rule_id;
    const g = map.get(key);
    if (g) {
      g.findings.push(f);
      if (!g.cweName && f.cwe_name) g.cweName = f.cwe_name;
      if ((SEV_RANK[f.severity] ?? 0) > (SEV_RANK[g.worst] ?? 0)) g.worst = f.severity;
    } else {
      map.set(key, { cwe: key, cweName: f.cwe_name, findings: [f], worst: f.severity });
    }
  }
  return [...map.values()].sort((a, b) => (SEV_RANK[b.worst] ?? 0) - (SEV_RANK[a.worst] ?? 0));
}

type PackageGroup = {
  pkg_name: string;
  installed_version: string | null;
  fixed_version: string | null;
  findings: FindingListItem[];
  worst: string;
};

function packageGroups(items: FindingListItem[]): PackageGroup[] {
  const map = new Map<string, PackageGroup>();
  for (const f of items) {
    const key = `${f.pkg_name ?? "?"}@${f.installed_version ?? "?"}`;
    const g = map.get(key);
    if (g) {
      g.findings.push(f);
      if (!g.fixed_version && f.fixed_version) g.fixed_version = f.fixed_version;
      if ((SEV_RANK[f.severity] ?? 0) > (SEV_RANK[g.worst] ?? 0)) g.worst = f.severity;
    } else {
      map.set(key, {
        pkg_name: f.pkg_name ?? "—",
        installed_version: f.installed_version,
        fixed_version: f.fixed_version,
        findings: [f],
        worst: f.severity,
      });
    }
  }
  return [...map.values()].sort((a, b) => (SEV_RANK[b.worst] ?? 0) - (SEV_RANK[a.worst] ?? 0));
}

function formatNow(locale: string): string {
  const bcp47 = locale === "es" ? "es-AR" : "en-US";
  return new Intl.DateTimeFormat(bcp47, { dateStyle: "long", timeStyle: "short" }).format(new Date());
}
