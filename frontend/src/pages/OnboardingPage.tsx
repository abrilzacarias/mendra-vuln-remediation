import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { onboardingApi, repositoriesApi, settingsApi } from "../api/endpoints";
import type {
  GitLabAccessibleRepo,
  HealthCheck,
  HealthCheckKey,
  RepositoryConfiguration,
  ScanProgress,
  SeverityThreshold,
} from "../api/types";
import { useAsync } from "../api/useAsync";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

const STEPS = ["repo", "analysis", "verify", "scan"] as const;
type Step = (typeof STEPS)[number];

const CHECK_KEYS: HealthCheckKey[] = ["gitlab", "webhook", "worker", "llm", "engines"];
const SEVERITIES: SeverityThreshold[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

const REDUCED_MOTION =
  typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

const CheckIcon = (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m5 12 5 5 9-10" />
  </svg>
);

const CrossIcon = (
  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" aria-hidden="true">
    <path d="M6 6l12 12M18 6 6 18" />
  </svg>
);

const Shield = (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

export function OnboardingPage() {
  const { t } = useI18n();
  const { logout } = useAuth();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>("repo");
  const [repoId, setRepoId] = useState<string | null>(null);
  const index = STEPS.indexOf(step);

  // "Salir" signs out rather than silently dropping into the dashboard with the
  // current session — otherwise a freshly-created account that exits onboarding
  // lands in the authenticated app and stale local state reads as the prior user.
  async function exit() {
    await logout();
    navigate("/login", { replace: true });
  }

  return (
    <div className="ob">
      <header className="ob-head">
        <div className="ob-brand">{Shield}Mendra</div>
        <button type="button" className="btn gh sm" onClick={() => void exit()}>{t("onboarding.exit")}</button>
      </header>

      <main className="ob-main">
        <ol className="ob-steps" aria-label={t("onboarding.title")}>
          {STEPS.map((s, i) => (
            <li key={s} className={i < index ? "done" : i === index ? "cur" : ""} aria-current={i === index ? "step" : undefined}>
              <span className="c">{i < index ? CheckIcon : i + 1}</span>
              <span className="l">{t(`onboarding.steps.${s}`)}</span>
            </li>
          ))}
          <span className="ob-rail" aria-hidden="true">
            <i style={{ width: `${(index / (STEPS.length - 1)) * 100}%` }} />
          </span>
        </ol>

        <section className="card ob-card" key={step}>
          <div className="ob-eyebrow mono">{t("onboarding.stepOf", { n: index + 1, total: STEPS.length })}</div>
          <h1>{t(`onboarding.${step}.title`)}</h1>
          <p className="ob-lead">{t(`onboarding.${step}.lead`)}</p>

          {step === "repo" && (
            <RepoStep onDone={(id) => { setRepoId(id); setStep("analysis"); }} />
          )}
          {step === "analysis" && repoId && (
            <AnalysisStep repoId={repoId} onBack={() => setStep("repo")} onDone={() => setStep("verify")} />
          )}
          {step === "verify" && repoId && (
            <VerifyStep repoId={repoId} onBack={() => setStep("analysis")} onDone={() => setStep("scan")} />
          )}
          {step === "scan" && repoId && <ScanStep repoId={repoId} onBack={() => setStep("verify")} />}
        </section>
      </main>
    </div>
  );
}

function Footer({
  onBack,
  next,
}: {
  onBack?: () => void;
  next: React.ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="ob-foot">
      {onBack ? (
        <button type="button" className="btn gh" onClick={onBack}>{t("onboarding.back")}</button>
      ) : <span />}
      {next}
    </div>
  );
}

function ErrorNote({ message }: { message: string }) {
  return <p className="ob-err" role="alert">{message}</p>;
}

// ── 1 · repository ──────────────────────────────────────────────────────────

function RepoStep({ onDone }: { onDone: (repoId: string) => void }) {
  const { user, loginWithGitLab } = useAuth();

  // An email/password account that has not linked GitLab yet has no token to
  // list or connect repos with — send it through the OAuth link flow first,
  // returning here (/onboarding) once GitLab is attached to the account.
  if (user != null && !user.has_gitlab) {
    return <ConnectGitLabPanel onConnect={() => loginWithGitLab("/onboarding")} />;
  }
  return <RepoPicker onDone={onDone} />;
}

const GitLabTanuki = (
  <svg width="18" height="18" viewBox="0 0 36 36" aria-hidden="true">
    <path d="M35.6 15 32 3.9c-.3-.9-1.6-.9-1.9 0L26.6 15H9.4L5.8 3.9c-.3-.9-1.6-.9-1.9 0L.4 15c-.3.9 0 1.8.7 2.3L18 32l17-14.7c.7-.5 1-1.5.6-2.3Z" fill="#FC6D26" />
  </svg>
);

function ConnectGitLabPanel({ onConnect }: { onConnect: () => void }) {
  const { t } = useI18n();
  const [params] = useSearchParams();
  const alreadyLinked = params.get("gitlab_error") === "already_linked";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 440 }}>
      <h3 style={{ margin: 0, fontSize: 18, fontWeight: 600 }}>{t("onboarding.repo.connectTitle")}</h3>
      <p className="mu" style={{ margin: 0, lineHeight: 1.6 }}>{t("onboarding.repo.connectLead")}</p>
      {alreadyLinked && <ErrorNote message={t("onboarding.repo.alreadyLinkedError")} />}
      <button
        type="button"
        className="btn ok"
        onClick={onConnect}
        style={{ gap: 10, height: 44, fontSize: 14.5, alignSelf: "flex-start" }}
      >
        {GitLabTanuki}
        {t("onboarding.repo.connectButton")}
      </button>
    </div>
  );
}

function RepoPicker({ onDone }: { onDone: (repoId: string) => void }) {
  const { t, rel } = useI18n();
  const repoState = useRepos();
  const { reload, select } = repoState;
  const [search, setSearch] = useState("");
  const [picked, setPicked] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { status, data, error: loadError, reload: refetch } = useAsync<GitLabAccessibleRepo[]>(
    () => repositoriesApi.listAccessible(),
    []
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (data ?? []).filter((r) => !q || r.name.toLowerCase().includes(q));
  }, [data, search]);

  async function next() {
    const repo = data?.find((r) => r.gitlab_project_id === picked);
    if (!repo) return;
    setBusy(true);
    setError(null);
    try {
      let id: string | undefined;
      if (repo.already_connected && repoState.status === "ready") {
        id = repoState.connected.find((c) => c.gitlab_project_id === repo.gitlab_project_id)?.id;
      }
      if (!id) id = (await repositoriesApi.connect(repo.gitlab_project_id)).id;
      await reload();
      select(id);
      onDone(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <>
      <label className="search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-3.5-3.5" />
        </svg>
        <input
          type="search"
          placeholder={t("repos.searchPlaceholder")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label={t("repos.searchPlaceholder")}
        />
      </label>

      {status === "loading" && <div className="ob-repos"><div className="ob-skel" /><div className="ob-skel" /><div className="ob-skel" /></div>}
      {status === "error" && (
        <>
          <ErrorNote message={loadError.message} />
          <button type="button" className="btn sm" onClick={refetch}>{t("common.retry")}</button>
        </>
      )}
      {status === "ok" && filtered.length === 0 && (
        <p className="mu">{search ? t("repos.emptyFiltered") : t("repos.emptyNoAccess")}</p>
      )}
      {status === "ok" && filtered.length > 0 && (
        <div className="ob-repos" role="radiogroup" aria-label={t("onboarding.steps.repo")}>
          {filtered.map((r) => (
            <button
              key={r.gitlab_project_id}
              type="button"
              role="radio"
              aria-checked={picked === r.gitlab_project_id}
              className="ob-repo"
              onClick={() => setPicked(r.gitlab_project_id)}
            >
              <span className="ob-radio" aria-hidden="true" />
              <span className="ob-repo-body">
                <span className="mono ob-repo-name">{r.name}</span>
                <span className="mu ob-repo-meta">
                  {t(`repos.visibility.${r.visibility}`)}
                  {r.default_branch && <> · <span className="mono">{r.default_branch}</span></>}
                  {r.last_activity_at && <> · {rel(r.last_activity_at)}</>}
                </span>
              </span>
              {r.already_connected && <span className="tag t-ok">{t("repos.alreadyConnected")}</span>}
            </button>
          ))}
        </div>
      )}

      {error && <ErrorNote message={error} />}
      <Footer
        next={
          <button type="button" className="btn pri" disabled={picked === null || busy} onClick={() => void next()}>
            {busy ? t("onboarding.repo.connecting") : t("onboarding.continue")}
          </button>
        }
      />
    </>
  );
}

// ── 2 · analysis ────────────────────────────────────────────────────────────

function AnalysisStep({ repoId, onBack, onDone }: { repoId: string; onBack: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const { status, data, error: loadError } = useAsync<RepositoryConfiguration>(
    () => settingsApi.getConfiguration(repoId),
    [repoId]
  );
  const [sast, setSast] = useState(true);
  const [sca, setSca] = useState(true);
  const [severity, setSeverity] = useState<SeverityThreshold>("MEDIUM");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!data) return;
    setSast(data.scan_sast_enabled);
    setSca(data.scan_sca_enabled);
    setSeverity(data.severity_threshold);
  }, [data]);

  async function next() {
    setBusy(true);
    setError(null);
    try {
      await settingsApi.updateConfiguration(repoId, {
        scan_sast_enabled: sast,
        scan_sca_enabled: sca,
        severity_threshold: severity,
      });
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  if (status === "loading") return <div className="ob-skel" style={{ height: 140 }} />;
  if (status === "error") return <ErrorNote message={loadError.message} />;

  return (
    <>
      <div className="ob-toggles">
        <Toggle on={sast} onChange={setSast} title={t("onboarding.analysis.sast")} desc={t("onboarding.analysis.sastDesc")} />
        <Toggle on={sca} onChange={setSca} title={t("onboarding.analysis.sca")} desc={t("onboarding.analysis.scaDesc")} />
      </div>

      <div className="ob-field">
        <div className="ob-field-title">{t("onboarding.analysis.severity")}</div>
        <div className="seg" role="group" aria-label={t("onboarding.analysis.severity")}>
          {SEVERITIES.map((s) => (
            <button key={s} type="button" className={severity === s ? "on" : ""} aria-pressed={severity === s} onClick={() => setSeverity(s)}>
              {t(`severity.${s.toLowerCase()}`)}
            </button>
          ))}
        </div>
        <p className="mu ob-hint">{t("onboarding.analysis.severityHint")}</p>
      </div>

      {error && <ErrorNote message={error} />}
      <Footer
        onBack={onBack}
        next={
          <button type="button" className="btn pri" disabled={busy || (!sast && !sca)} onClick={() => void next()}>
            {t("onboarding.continue")}
          </button>
        }
      />
    </>
  );
}

function Toggle({ on, onChange, title, desc }: { on: boolean; onChange: (v: boolean) => void; title: string; desc: string }) {
  return (
    <button type="button" className={`ob-toggle ${on ? "on" : ""}`} aria-pressed={on} onClick={() => onChange(!on)}>
      <span className="ob-toggle-body">
        <span className="ob-toggle-title">{title}</span>
        <span className="mu ob-toggle-desc">{desc}</span>
      </span>
      <span className="sw" role="presentation" aria-checked={on} />
    </button>
  );
}

// ── 3 · verification ────────────────────────────────────────────────────────

function VerifyStep({ repoId, onBack, onDone }: { repoId: string; onBack: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const [checks, setChecks] = useState<HealthCheck[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState(0);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let alive = true;
    setChecks(null);
    setError(null);
    setRevealed(0);
    onboardingApi.health(repoId)
      .then((r) => alive && setChecks(r.checks))
      .catch((err) => alive && setError(err instanceof Error ? err.message : String(err)));
    return () => { alive = false; };
  }, [repoId, attempt]);

  // Results arrive together; revealing them one at a time lets the reader
  // follow each hop instead of a list that flips all at once.
  useEffect(() => {
    if (!checks || revealed >= CHECK_KEYS.length) return;
    const id = setTimeout(() => setRevealed((n) => n + 1), REDUCED_MOTION ? 0 : 420);
    return () => clearTimeout(id);
  }, [checks, revealed]);

  const byKey = new Map(checks?.map((c) => [c.key, c]));
  const finished = checks !== null && revealed >= CHECK_KEYS.length;
  const failed = checks?.filter((c) => !c.ok) ?? [];

  return (
    <>
      <ul className="ob-checks">
        {CHECK_KEYS.map((key, i) => {
          const c = byKey.get(key);
          const state = error ? "wait" : !checks ? (i === 0 ? "run" : "wait") : i < revealed ? (c?.ok ? "ok" : "fail") : i === revealed ? "run" : "wait";
          return (
            <li key={key} className={`ob-check ${state}`}>
              <span className="ob-ic" aria-hidden="true">
                {state === "ok" ? CheckIcon : state === "fail" ? CrossIcon : state === "run" ? <span className="ob-spin" /> : null}
              </span>
              <span className="ob-check-body">
                <span className="ob-check-title">{t(`onboarding.verify.${key}`)}</span>
                <span className="mu ob-check-desc">
                  {state === "ok" && c ? <span className="mono">{c.detail}</span>
                    : state === "fail" ? t(`onboarding.verify.${key}Fail`)
                    : t(`onboarding.verify.${key}Desc`)}
                </span>
              </span>
            </li>
          );
        })}
      </ul>

      {error && <ErrorNote message={error} />}
      {finished && failed.length === 0 && <p className="ob-ok">{t("onboarding.verify.allOk")}</p>}
      {(error || (finished && failed.length > 0)) && (
        <div className="ob-retry">
          <span className="mu">{t("onboarding.verify.someFailed")}</span>
          <button type="button" className="btn sm" onClick={() => setAttempt((n) => n + 1)}>{t("common.retry")}</button>
        </div>
      )}

      <Footer
        onBack={onBack}
        next={
          <button type="button" className="btn pri" disabled={!finished} onClick={onDone}>
            {t("onboarding.continue")}
          </button>
        }
      />
    </>
  );
}

// ── 4 · first scan ──────────────────────────────────────────────────────────

const PHASES = ["queued", "detect", "remediate", "done"] as const;

function phaseIndex(p: ScanProgress): number {
  if (p.status === "queued") return 0;
  if (p.status === "completed" || p.status === "failed") return 3;
  return p.findings > 0 ? 2 : 1;
}

function ScanStep({ repoId, onBack }: { repoId: string; onBack: () => void }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [scanId, setScanId] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function start() {
    setStarting(true);
    setError(null);
    try {
      const r = await onboardingApi.initialScan(repoId);
      setScanId(r.scan_run_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setStarting(false);
    }
  }

  useEffect(() => {
    if (!scanId) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const p = await onboardingApi.progress(scanId);
        if (!alive) return;
        setProgress(p);
        if (p.status === "completed" || p.status === "failed") return;
      } catch {
        /* transient: keep polling */
      }
      if (alive) timer = setTimeout(poll, 2000);
    };
    void poll();
    return () => { alive = false; clearTimeout(timer); };
  }, [scanId]);

  const current = progress ? phaseIndex(progress) : 0;
  const finished = progress?.status === "completed" || progress?.status === "failed";

  if (!scanId) {
    return (
      <>
        <ol className="ob-plan">
          <li>{t("onboarding.scan.plan1")}</li>
          <li>{t("onboarding.scan.plan2")}</li>
          <li>{t("onboarding.scan.plan3")}</li>
        </ol>
        <p className="mu ob-hint">{t("onboarding.scan.note")}</p>
        {error && <ErrorNote message={error} />}
        <Footer
          onBack={onBack}
          next={
            <button type="button" className="btn pri" disabled={starting} onClick={() => void start()}>
              {starting ? t("onboarding.scan.starting") : t("onboarding.scan.start")}
            </button>
          }
        />
      </>
    );
  }

  return (
    <>
      {progress && (
        <div className="mu ob-target">
          <span className="mono">{progress.branch}</span> · <span className="mono">{progress.commit_sha.slice(0, 8)}</span>
        </div>
      )}

      <ul className="ob-checks">
        {PHASES.map((ph, i) => {
          const failedHere = progress?.status === "failed" && i === 3;
          const state = failedHere ? "fail" : i < current || (finished && i === 3) ? "ok" : i === current ? "run" : "wait";
          return (
            <li key={ph} className={`ob-check ${state}`}>
              <span className="ob-ic" aria-hidden="true">
                {state === "ok" ? CheckIcon : state === "fail" ? CrossIcon : state === "run" ? <span className="ob-spin" /> : null}
              </span>
              <span className="ob-check-body">
                <span className="ob-check-title">{t(`onboarding.scan.phase.${ph}`)}</span>
                {ph === "remediate" && progress && current >= 2 && (
                  <span className="mu ob-check-desc">{t("onboarding.scan.proposed", { n: progress.patches })}</span>
                )}
              </span>
            </li>
          );
        })}
      </ul>

      {!finished && (
        <div className="bar ob-ind" role="progressbar" aria-label={t("onboarding.scan.running")}><i /></div>
      )}

      {progress?.status === "completed" && (
        <div className="ob-result">
          <div><span className="ob-num">{progress.findings}</span><span className="mu">{t("onboarding.scan.findings")}</span></div>
          <div><span className="ob-num">{progress.patches}</span><span className="mu">{t("onboarding.scan.patches")}</span></div>
        </div>
      )}
      {progress?.status === "failed" && <ErrorNote message={progress.error_message || t("common.error")} />}

      <Footer
        next={
          finished ? (
            <button type="button" className="btn pri" onClick={() => navigate("/dashboard")}>{t("onboarding.finish")}</button>
          ) : (
            <span className="ob-bg">
              <span className="mu">{t("onboarding.scan.background")}</span>
              <button type="button" className="btn" onClick={() => navigate("/dashboard")}>{t("onboarding.finish")}</button>
            </span>
          )
        }
      />
    </>
  );
}
