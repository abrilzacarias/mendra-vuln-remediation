import { useEffect, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useI18n } from "../i18n";

export type ReportMeta = { label: string; value: string };

type Props = {
  title: string;
  subtitle?: string | null;
  meta: ReportMeta[];
  onClose: () => void;
  loading?: boolean;
  children: ReactNode;
};

export function ReportView({ title, subtitle, meta, onClose, loading, children }: Props) {
  const { t } = useI18n();

  // Close on Escape so the overlay behaves like a modal.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return createPortal(
    <div className="report-overlay" role="dialog" aria-modal="true" aria-label={title}>
      <div className="report-bar no-print">
        <button type="button" className="btn pri sm" onClick={() => window.print()} disabled={loading}>
          {t("report.print")}
        </button>
        <button type="button" className="btn sm" onClick={onClose}>
          {t("common.close")}
        </button>
      </div>
      <div className="report">
        <header className="report-head">
          <h1>{title}</h1>
          {subtitle && <div className="report-sub">{subtitle}</div>}
          {meta.length > 0 && (
            <dl className="report-meta">
              {meta.map((m) => (
                <div key={m.label}>
                  <dt>{m.label}</dt>
                  <dd>{m.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </header>
        {loading ? <p className="report-empty">{t("report.loading")}</p> : children}
      </div>
    </div>,
    document.body,
  );
}

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
const SEV_CLASS: Record<string, string> = {
  CRITICAL: "crit",
  HIGH: "high",
  MEDIUM: "med",
  LOW: "low",
  INFO: "low",
};

/** Shared severity summary tiles used by the findings reports. */
export function SeveritySummary({ counts }: { counts: Record<string, number> }) {
  const { t } = useI18n();
  return (
    <div className="report-sevbar">
      {SEV_ORDER.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
        <div key={s} className={`sevtile ${SEV_CLASS[s]}`}>
          <b>{counts[s] ?? 0}</b>
          <span>{t(`severity.${s.toLowerCase()}`)}</span>
        </div>
      ))}
    </div>
  );
}

export function severityClass(severity: string): string {
  return SEV_CLASS[severity.toUpperCase()] ?? "low";
}
