import { useState } from "react";
import { Link } from "react-router-dom";
import { useI18n } from "../i18n";

const Check = (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m5 12 5 5 9-10" />
  </svg>
);

const Shield = (
  <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#8E84F7" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

export function OnboardingPage() {
  const { t } = useI18n();
  const [provider, setProvider] = useState<"github" | "gitlab">("github");
  const [ci, setCi] = useState<"actions" | "gitlab" | "jenkins">("actions");

  return (
    <div style={{ minHeight: "100vh", background: "var(--bg)" }}>
      <header style={{ display: "flex", flexWrap: "wrap", gap: 16, alignItems: "center", justifyContent: "space-between", padding: "20px 40px", borderBottom: "1px solid #1E2530" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, fontWeight: 600, fontSize: 17 }}>
          {Shield}
          {t("onboarding.header")}
        </div>
        <nav aria-label="Steps" style={{ display: "flex", flexWrap: "wrap", gap: 22 }}>
          <div className="step done"><span className="c">{Check}</span>{t("onboarding.stepRepo")}</div>
          <div className="step done"><span className="c">{Check}</span>{t("onboarding.stepBranches")}</div>
          <div className="step cur"><span className="c mono">3</span>{t("onboarding.stepPipeline")}</div>
          <div className="step"><span className="c mono">4</span>{t("onboarding.stepVerify")}</div>
        </nav>
        <span className="mu" style={{ fontSize: 13 }}>
          {t("onboarding.hostHint", { host: "mendra.lumen.internal" })}
        </span>
      </header>

      <div style={{ maxWidth: 1280, margin: "0 auto", padding: "36px 40px 56px" }}>
        <div style={{ marginBottom: 28 }}>
          <div className="mono" style={{ fontSize: 12, color: "var(--accent-weak)", letterSpacing: ".08em" }}>
            {t("onboarding.initialSetup")}
          </div>
          <h1 style={{ marginTop: 6, fontSize: 26 }}>{t("onboarding.title")}</h1>
          <p className="mu" style={{ margin: "6px 0 0", maxWidth: 640 }}>{t("onboarding.subtitle")}</p>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 24, alignItems: "flex-start" }}>
          <div style={{ flex: "999 1 560px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
            <section className="card" aria-labelledby="s1">
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 16 }}>
                <h2 id="s1" style={{ fontSize: 15 }}>{t("onboarding.repoSection")}</h2>
                <span className="tag t-ok"><span className="dot" />{t("onboarding.repoConnected")}</span>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 16, alignItems: "center", marginBottom: 14 }}>
                <div className="seg" role="group" aria-label="Provider">
                  <button type="button" className={provider === "github" ? "on" : ""} aria-pressed={provider === "github"} onClick={() => setProvider("github")}>GitHub</button>
                  <button type="button" className={provider === "gitlab" ? "on" : ""} aria-pressed={provider === "gitlab"} onClick={() => setProvider("gitlab")}>GitLab</button>
                </div>
                <span className="mu" style={{ fontSize: 13 }}>
                  {t("onboarding.orgLabel", { org: "lumen-health" })}
                </span>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center", justifyContent: "space-between", padding: "12px 14px", border: "1px solid var(--border-strong)", borderRadius: 8, background: "var(--panel-2)" }}>
                <div>
                  <div className="mono" style={{ fontSize: 14 }}>lumen-health/patient-api</div>
                  <div className="mu" style={{ fontSize: 12, marginTop: 2 }}>{t("onboarding.repoStats")}</div>
                </div>
                <button type="button" className="btn sm">{t("onboarding.changeRepo")}</button>
              </div>
              <p className="mu" style={{ fontSize: 12, margin: "12px 0 0" }}>{t("onboarding.repoPermissions")}</p>
            </section>

            <section className="card" aria-labelledby="s2">
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 14 }}>
                <h2 id="s2" style={{ fontSize: 15 }}>{t("onboarding.branchesSection")}</h2>
                <span className="mu" style={{ fontSize: 13 }}>{t("onboarding.branchPatterns")}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 10 }}>
                {[
                  { id: "b1", name: "main", tagKey: "onboarding.tagDefault", checked: true },
                  { id: "b2", name: "develop", tagKey: "onboarding.tagProtected", checked: true },
                  { id: "b3", name: "release/*", tag: t("onboarding.tagBranchCount", { n: 4 }), checked: true },
                  { id: "b4", name: "feature/*", tag: t("onboarding.tagBranchCount", { n: 23 }), checked: false },
                ].map((b) => (
                  <div className="opt" key={b.id}>
                    <input type="checkbox" id={b.id} defaultChecked={b.checked} />
                    <label htmlFor={b.id}>
                      <span className="mono">{b.name}</span>
                      <span className="tag">{"tagKey" in b ? t(b.tagKey as string) : b.tag}</span>
                    </label>
                  </div>
                ))}
              </div>
              <div className="opt" style={{ marginTop: 10 }}>
                <input type="checkbox" id="b5" defaultChecked />
                <label htmlFor="b5"><span>{t("onboarding.scanPrs")}</span></label>
              </div>
            </section>

            <section className="card" aria-labelledby="s3" style={{ borderColor: "#3A3578" }}>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 14 }}>
                <h2 id="s3" style={{ fontSize: 15 }}>{t("onboarding.pipelineSection")}</h2>
                <div className="seg" role="group" aria-label="CI">
                  <button type="button" className={ci === "actions" ? "on" : ""} aria-pressed={ci === "actions"} onClick={() => setCi("actions")}>GitHub Actions</button>
                  <button type="button" className={ci === "gitlab" ? "on" : ""} aria-pressed={ci === "gitlab"} onClick={() => setCi("gitlab")}>GitLab CI</button>
                  <button type="button" className={ci === "jenkins" ? "on" : ""} aria-pressed={ci === "jenkins"} onClick={() => setCi("jenkins")}>Jenkins</button>
                </div>
              </div>
              <p className="mu" style={{ margin: "0 0 12px", fontSize: 13 }}>
                {t("onboarding.pipelineHint", {
                  path: ".github/workflows/mendra.yml",
                  label: "mendra",
                })}
              </p>
              <div className="code" aria-label="Workflow">
                <div className="line"><span className="k">name</span>: mendra</div>
                <div className="line"><span className="k">on</span>:</div>
                <div className="line">  <span className="k">push</span>:</div>
                <div className="line">    <span className="k">branches</span>: [main, develop, <span className="s">'release/*'</span>]</div>
                <div className="line">  <span className="k">pull_request</span>:</div>
                <div className="line">    <span className="k">branches</span>: [main, develop]</div>
                <div className="line"><span className="k">jobs</span>:</div>
                <div className="line">  <span className="f">scan</span>:</div>
                <div className="line">    <span className="k">runs-on</span>: [self-hosted, mendra]</div>
                <div className="line">    <span className="k">steps</span>:</div>
                <div className="line">      - <span className="k">uses</span>: actions/checkout@v4</div>
                <div className="line">      - <span className="k">uses</span>: mendra/scan-action@v0.9</div>
                <div className="line">        <span className="k">with</span>:</div>
                <div className="line">          <span className="k">engine</span>: sast,sca</div>
                <div className="line">          <span className="k">server</span>: <span className="s">https://mendra.lumen.internal</span></div>
                <div className="line">          <span className="k">fix</span>: pull-request</div>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 14 }}>
                <button type="button" className="btn sm">{t("onboarding.copyWorkflow")}</button>
                <button type="button" className="btn sm">{t("onboarding.createPrWorkflow")}</button>
              </div>
            </section>
          </div>

          <aside style={{ flex: "1 1 380px", maxWidth: 460, minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }} aria-label="Verification">
            <section className="card">
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <h2 style={{ fontSize: 15 }}>{t("onboarding.verifySection")}</h2>
                <span className="tag t-ok"><span className="dot" />{t("onboarding.stableConnection")}</span>
              </div>
              <div className="chk">
                <span className="ic ok">{Check}</span>
                <div><div style={{ fontWeight: 500 }}>{t("onboarding.repoAccessible")}</div><div className="mu mono" style={{ fontSize: 12 }}>lumen-health/patient-api</div></div>
              </div>
              <div className="chk">
                <span className="ic ok">{Check}</span>
                <div><div style={{ fontWeight: 500 }}>{t("onboarding.webhookReceived")}</div><div className="mu" style={{ fontSize: 12 }}>{t("onboarding.webhookDesc")}</div></div>
              </div>
              <div className="chk">
                <span className="ic ok">{Check}</span>
                <div><div style={{ fontWeight: 500 }}>{t("onboarding.runnerOnline")}</div><div className="mu mono" style={{ fontSize: 12 }}>runner-01 · v0.9.2 · linux/x64 · 8 vCPU</div></div>
              </div>
              <div className="chk">
                <span className="ic ok">{Check}</span>
                <div><div style={{ fontWeight: 500 }}>{t("onboarding.llmReachable")}</div><div className="mu mono" style={{ fontSize: 12 }}>qwen2.5-coder-32b · 412 ms</div></div>
              </div>
              <div className="chk">
                <span className="ic run">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" aria-hidden="true"><path d="M12 4a8 8 0 1 0 8 8" /></svg>
                </span>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 500 }}>{t("onboarding.testScan")}</div>
                  <div className="mu" style={{ fontSize: 12, marginBottom: 8 }}>{t("onboarding.testScanDesc")}</div>
                  <div className="bar" role="progressbar" aria-valuenow={64} aria-valuemin={0} aria-valuemax={100} aria-label={t("onboarding.testScan")}>
                    <i style={{ width: "64%" }} />
                  </div>
                  <div className="mu mono" style={{ fontSize: 11, marginTop: 4 }}>64%</div>
                </div>
              </div>
            </section>

            <section className="card" style={{ padding: "14px 0 0" }}>
              <div className="mu mono" style={{ fontSize: 11, letterSpacing: ".06em", padding: "0 16px 8px" }}>
                {t("onboarding.runnerLog")}
              </div>
              <div className="code" style={{ border: 0, borderTop: "1px solid var(--border)", borderRadius: "0 0 10px 10px", fontSize: 12 }}>
                <div className="line"><span className="cm">14:02:11</span> runner-01 connected to mendra.lumen.internal</div>
                <div className="line"><span className="cm">14:02:12</span> runner-01 job #1 received · sast+sca</div>
                <div className="line"><span className="cm">14:02:19</span> sast 1,240 files · 0 parse errors</div>
                <div className="line"><span className="cm">14:02:24</span> sca 312 dependencies · lockfile ok</div>
              </div>
            </section>

            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <Link className="btn pri w" to="/dashboard">{t("onboarding.finishAndOpen")}</Link>
              <p className="mu" style={{ margin: 0, fontSize: 12, textAlign: "center" }}>{t("onboarding.finishHint")}</p>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}
