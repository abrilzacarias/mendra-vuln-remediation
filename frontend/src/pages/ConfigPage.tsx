import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { settingsApi } from "../api/endpoints";
import type {
  RepositoryConfiguration,
  RepositoryConfigurationUpdate,
  SeverityThreshold,
  SystemRuntime,
} from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n, type Locale } from "../i18n";
import { useRepos } from "../repos/RepoContext";

type SaveState = "idle" | "saving" | "saved" | "error";

const SEVERITY_LEVELS: SeverityThreshold[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const LANGUAGE_OPTIONS = ["python", "javascript", "typescript", "java", "go", "ruby", "other"];

export function ConfigPage() {
  const { t, locale, setLocale } = useI18n();
  const repoState = useRepos();
  const selectedRepo = repoState.status === "ready" ? repoState.selected : null;

  return (
    <>
      <div>
        <div className="crumb">
          <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("config.breadcrumb")}
        </div>
        <h1 style={{ marginTop: 2 }}>{t("config.title")}</h1>
      </div>

      <section className="card set" id="language" aria-labelledby="h-lang">
        <h2 id="h-lang" className="l" style={{ fontSize: 16 }}>{t("config.section.language")}</h2>
        <div className="seg" role="group" aria-label={t("config.language.label")}>
          {(["en", "es"] as const).map((loc) => (
            <button
              key={loc}
              type="button"
              className={locale === loc ? "on" : ""}
              aria-pressed={locale === loc}
              onClick={() => setLocale(loc as Locale)}
            >
              {loc === "en" ? t("config.language.english") : t("config.language.spanish")}
            </button>
          ))}
        </div>
      </section>

      {selectedRepo ? (
        <RepoConfigSections repositoryId={selectedRepo.id} />
      ) : (
        <section className="card">
          <p className="mu" style={{ fontSize: 13 }}>{t("config.noRepo")}</p>
        </section>
      )}

      <SystemSections />
    </>
  );
}

// ── per-repo editable sections ───────────────────────────────────────────────

function RepoConfigSections({ repositoryId }: { repositoryId: string }) {
  const { t } = useI18n();
  const { status, data, error, reload } = useAsync<RepositoryConfiguration>(
    () => settingsApi.getConfiguration(repositoryId),
    [repositoryId],
  );

  if (status === "loading") {
    return <section className="card"><div className="mu">{t("config.loading")}</div></section>;
  }
  if (status === "error") {
    return (
      <section className="card err">
        <h2 style={{ marginBottom: 6 }}>{t("config.loadError")}</h2>
        <p className="mu" style={{ fontSize: 13 }}>{error.message}</p>
        <button type="button" className="btn sm" style={{ marginTop: 10 }} onClick={reload}>
          {t("common.retry")}
        </button>
      </section>
    );
  }
  if (!data) return null;

  return <RepoConfigForm initial={data} repositoryId={repositoryId} />;
}

function RepoConfigForm({ initial, repositoryId }: { initial: RepositoryConfiguration; repositoryId: string }) {
  const { t } = useI18n();
  const [draft, setDraft] = useState<RepositoryConfiguration>(initial);
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState<string | null>(null);

  // Re-sync when the repo changes (new initial payload comes in)
  useEffect(() => {
    setDraft(initial);
    setSaveState("idle");
    setSaveError(null);
  }, [initial]);

  const dirty = useMemo(() => !shallowEqual(draft, initial), [draft, initial]);

  const patch = useCallback(<K extends keyof RepositoryConfiguration>(key: K, value: RepositoryConfiguration[K]) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setSaveState("idle");
  }, []);

  const onSave = async () => {
    const body: RepositoryConfigurationUpdate = {
      scan_sast_enabled: draft.scan_sast_enabled,
      scan_sca_enabled: draft.scan_sca_enabled,
      scan_on_push: draft.scan_on_push,
      scan_on_pr: draft.scan_on_pr,
      severity_threshold: draft.severity_threshold,
      exclusion_paths: draft.exclusion_paths,
      excluded_rules: draft.excluded_rules,
      output_language: draft.output_language,
      confidence_threshold: draft.confidence_threshold,
    };
    setSaveState("saving");
    setSaveError(null);
    try {
      const saved = await settingsApi.updateConfiguration(repositoryId, body);
      setDraft(saved);
      setSaveState("saved");
    } catch (err) {
      setSaveState("error");
      setSaveError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <>
      <section className="card" id="engine" aria-labelledby="h-engine">
        <h2 id="h-engine" style={{ fontSize: 16, marginBottom: 6 }}>{t("config.section.engine")}</h2>

        <ToggleRow
          label={t("config.engine.sastTitle")}
          desc={t("config.engine.sastDesc")}
          checked={draft.scan_sast_enabled}
          onChange={(v) => patch("scan_sast_enabled", v)}
        />
        <ToggleRow
          label={t("config.engine.scaTitle")}
          desc={t("config.engine.scaDesc")}
          checked={draft.scan_sca_enabled}
          onChange={(v) => patch("scan_sca_enabled", v)}
        />
        <ToggleRow
          label={t("config.engine.prTitle")}
          checked={draft.scan_on_pr}
          onChange={(v) => patch("scan_on_pr", v)}
        />

        <div style={{ borderTop: "1px solid var(--border)", marginTop: 14, paddingTop: 14 }}>
          <b style={{ display: "block", marginBottom: 10 }}>{t("config.engine.excludedTitle")}</b>
          <ExcludedPathsEditor
            paths={draft.exclusion_paths}
            onChange={(paths) => patch("exclusion_paths", paths)}
          />
        </div>
      </section>

      <section className="card" id="policy" aria-labelledby="h-policy">
        <h2 id="h-policy" style={{ fontSize: 16, marginBottom: 6 }}>{t("config.section.policy")}</h2>

        <div className="set">
          <div className="l">
            <b>{t("config.policy.severityTitle")}</b>
            <span>{t("config.policy.severityDesc")}</span>
          </div>
          <div className="seg" role="group" aria-label={t("config.policy.severityTitle")}>
            {SEVERITY_LEVELS.map((lvl) => (
              <button
                key={lvl}
                type="button"
                className={draft.severity_threshold === lvl ? "on" : ""}
                aria-pressed={draft.severity_threshold === lvl}
                onClick={() => patch("severity_threshold", lvl)}
              >
                {t(`severity.${lvl.toLowerCase()}`)}
              </button>
            ))}
          </div>
        </div>

        <div className="set" style={{ marginTop: 14 }}>
          <div className="l">
            <b>{t("config.policy.outputLanguageTitle")}</b>
            <span>{t("config.policy.outputLanguageDesc")}</span>
          </div>
          <select
            className="fld"
            value={LANGUAGE_OPTIONS.includes(draft.output_language) ? draft.output_language : "other"}
            onChange={(e) => patch("output_language", e.target.value)}
            aria-label={t("config.policy.outputLanguageTitle")}
            style={{ minWidth: 140 }}
          >
            {LANGUAGE_OPTIONS.map((lang) => (
              <option key={lang} value={lang}>{lang}</option>
            ))}
          </select>
        </div>

        <div className="set" style={{ marginTop: 14 }}>
          <div className="l">
            <b>{t("config.policy.confidenceThresholdTitle")}</b>
            <span>{t("config.policy.confidenceThresholdDesc")}</span>
          </div>
          <input
            type="number"
            className="fld mono"
            min={0}
            max={1}
            step={0.1}
            value={draft.confidence_threshold ?? ""}
            onChange={(e) => {
              const v = e.target.value === "" ? null : parseFloat(e.target.value);
              patch("confidence_threshold", v);
            }}
            placeholder="0.85"
            aria-label={t("config.policy.confidenceThresholdTitle")}
            style={{ minWidth: 80, maxWidth: 100 }}
          />
        </div>
      </section>

      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <SaveBar dirty={dirty} state={saveState} error={saveError} onSave={onSave} />
      </div>
    </>
  );
}

function ToggleRow({ label, desc, checked, onChange }:
  { label: string; desc?: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="set">
      <div className="l">
        <b>{label}</b>
        {desc && <span>{desc}</span>}
      </div>
      <button
        type="button"
        className="sw"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
      />
    </div>
  );
}

function ExcludedPathsEditor({ paths, onChange }: { paths: string[]; onChange: (v: string[]) => void }) {
  const { t } = useI18n();
  const [draft, setDraft] = useState("");

  const add = () => {
    const trimmed = draft.trim();
    if (!trimmed || paths.includes(trimmed)) return;
    onChange([...paths, trimmed]);
    setDraft("");
  };

  const remove = (path: string) => onChange(paths.filter((p) => p !== path));

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
        {paths.length === 0 && (
          <span className="mu" style={{ fontSize: 12 }}>—</span>
        )}
        {paths.map((p) => (
          <span key={p} className="tag mono" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            {p}
            <button
              type="button"
              onClick={() => remove(p)}
              aria-label={t("config.engine.removePath", { path: p })}
              style={{
                border: 0, background: "transparent", color: "var(--muted)",
                cursor: "pointer", padding: 0, fontSize: 14, lineHeight: 1,
              }}
            >
              ×
            </button>
          </span>
        ))}
      </div>
      <div style={{ display: "flex", gap: 8 }}>
        <input
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } }}
          placeholder={t("config.engine.pathPlaceholder")}
          className="fld mono"
          style={{ flex: "1 1 auto", minWidth: 160 }}
          aria-label={t("config.engine.excludedTitle")}
        />
        <button type="button" className="btn sm" onClick={add} disabled={!draft.trim()}>
          {t("config.engine.addPath")}
        </button>
      </div>
    </>
  );
}

function SaveBar({ dirty, state, error, onSave }:
  { dirty: boolean; state: SaveState; error: string | null; onSave: () => void }) {
  const { t } = useI18n();
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      {state === "saved" && <span className="mu" style={{ fontSize: 12 }}>{t("config.saved")}</span>}
      {state === "error" && (
        <span style={{ color: "var(--error-text)", fontSize: 12 }} title={error ?? ""}>
          {t("config.saveError")}
        </span>
      )}
      <button
        type="button"
        className="btn pri"
        onClick={onSave}
        disabled={!dirty || state === "saving"}
      >
        {state === "saving" ? t("config.saving") : t("config.save")}
      </button>
    </div>
  );
}

// ── read-only system sections ────────────────────────────────────────────────

function SystemSections() {
  const { t } = useI18n();
  const { status, data } = useAsync<SystemRuntime>(() => settingsApi.getSystemRuntime(), []);

  if (status !== "ok" || !data) return null;

  const host = (() => {
    try { return new URL(data.gitlab_url).host; } catch { return data.gitlab_url; }
  })();

  return (
    <>
      <section className="card" id="llm" aria-labelledby="h-llm">
        <h2 id="h-llm" style={{ fontSize: 16, marginBottom: 6 }}>{t("config.section.llm")}</h2>
        <ReadonlyRow label={t("config.llm.endpointTitle")} value={data.llm_endpoint} />
        <ReadonlyRow label={t("config.llm.modelTitle")} value={data.llm_model} />
        <ReadonlyRow label={t("config.llm.temperatureTitle")} value={data.llm_temperature.toString()} />
        <ReadonlyRow label={t("config.llm.ctxTitle")} value={`${data.llm_num_ctx} tokens`} />
        <ReadonlyRow label={t("config.llm.seedTitle")} value={data.llm_seed.toString()} />
        <ReadonlyRow label={t("config.policy.autoPublishTitle")} value={data.auto_publish_threshold.toFixed(2)} />
      </section>

      <section className="card" id="integrations" aria-labelledby="h-int">
        <h2 id="h-int" style={{ fontSize: 16, marginBottom: 6 }}>{t("config.section.integrations")}</h2>
        <div className="set">
          <div className="l">
            <b>{t("config.integrations.gitlab")}</b>
          </div>
          <span className={`tag ${data.gitlab_url ? "t-ok" : ""}`}>
            {data.gitlab_url ? t("config.integrations.gitlabConnectedTo", { host })
              : t("config.integrations.gitlabNotConnected")}
          </span>
        </div>
      </section>
    </>
  );
}

function ReadonlyRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="set">
      <div className="l"><b>{label}</b></div>
      <span className="fld mono" style={{ minWidth: 140 }}>{value}</span>
    </div>
  );
}

// ── utils ────────────────────────────────────────────────────────────────────

function shallowEqual(a: RepositoryConfiguration, b: RepositoryConfiguration): boolean {
  if (a.scan_sast_enabled !== b.scan_sast_enabled) return false;
  if (a.scan_sca_enabled !== b.scan_sca_enabled) return false;
  if (a.scan_on_push !== b.scan_on_push) return false;
  if (a.scan_on_pr !== b.scan_on_pr) return false;
  if (a.severity_threshold !== b.severity_threshold) return false;
  if (!arrayEqual(a.exclusion_paths, b.exclusion_paths)) return false;
  if (!arrayEqual(a.excluded_rules, b.excluded_rules)) return false;
  if (a.output_language !== b.output_language) return false;
  if (a.confidence_threshold !== b.confidence_threshold) return false;
  return true;
}

function arrayEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
