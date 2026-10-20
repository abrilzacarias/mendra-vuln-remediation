import { useState } from "react";
import { Link } from "react-router-dom";
import { useI18n, type Locale } from "../i18n";

type Toggle = {
  id: string;
  titleKey: string;
  descKey: string;
};

export function ConfigPage() {
  const { t, locale, setLocale } = useI18n();
  const [switches, setSwitches] = useState<Record<string, boolean>>({
    sast: true, sca: true, push: true, pr: true,
    syntaxGate: true, testGate: true, airgap: true,
    blockCritical: true, blockHigh: true, blockMedium: false, blockLow: false,
  });
  const toggle = (id: string) => setSwitches((s) => ({ ...s, [id]: !s[id] }));

  const Switch = ({ id, label }: { id: string; label: string }) => (
    <button
      type="button"
      className="sw"
      role="switch"
      aria-checked={switches[id] ?? false}
      aria-label={label}
      onClick={() => toggle(id)}
    />
  );

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
        <div>
          <div className="crumb">
            <Link to="/dashboard">{t("nav.dashboard")}</Link> / {t("config.breadcrumb")}
          </div>
          <h1 style={{ marginTop: 2 }}>{t("config.title")}</h1>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <Link className="btn" to="/dashboard">{t("config.back")}</Link>
          <button type="button" className="btn pri">{t("config.save")}</button>
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 24, alignItems: "flex-start" }}>
        <nav className="sub" aria-label="Secciones">
          <a href="#language" className={true ? "" : "on"}>{t("config.section.language")}</a>
          <a href="#motor">{t("config.section.engine")}</a>
          <a href="#llm">{t("config.section.llm")}</a>
          <a href="#politicas">{t("config.section.policy")}</a>
          <a href="#integraciones">{t("config.section.integrations")}</a>
        </nav>

        <div style={{ flex: "999 1 560px", minWidth: 0, display: "flex", flexDirection: "column", gap: 18 }}>

          <section className="card" id="language" aria-labelledby="h-lang">
            <h2 id="h-lang" style={{ fontSize: 16 }}>{t("config.section.language")}</h2>
            <p className="mu" style={{ fontSize: 13, margin: "4px 0 10px" }}>
              {t("config.language.caption")}
            </p>
            <div className="set" style={{ borderBottom: 0, paddingBottom: 0 }}>
              <div className="l">
                <b>{t("config.language.label")}</b>
              </div>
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
            </div>
          </section>

          <section className="card" id="motor" aria-labelledby="h-motor">
            <h2 id="h-motor" style={{ fontSize: 16 }}>{t("config.section.engine")}</h2>
            <p className="mu" style={{ fontSize: 13, margin: "4px 0 6px" }}>{t("config.engine.subtitle")}</p>
            {ENGINE_TOGGLES.map((tog) => (
              <div className="set" key={tog.id}>
                <div className="l">
                  <b>{t(tog.titleKey)}</b>
                  <span>{t(tog.descKey)}</span>
                </div>
                <Switch id={tog.id} label={t(tog.titleKey)} />
              </div>
            ))}
            <div className="set">
              <div className="l">
                <b>{t("config.engine.scheduleTitle")}</b>
                <span>{t("config.engine.scheduleDesc")}</span>
              </div>
              <span className="fld mono" style={{ minWidth: 140 }}>02:00 UTC-3</span>
            </div>
            <div className="set">
              <div className="l">
                <b>{t("config.engine.excludedTitle")}</b>
                <span>{t("config.engine.excludedDesc")}</span>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                <span className="tag mono">node_modules/**</span>
                <span className="tag mono">dist/**</span>
                <span className="tag mono">**/*.test.ts</span>
                <button type="button" className="tag" style={{ cursor: "pointer" }}>{t("config.engine.addPath")}</button>
              </div>
            </div>
          </section>

          <section className="card" id="llm" aria-labelledby="h-llm">
            <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
              <h2 id="h-llm" style={{ fontSize: 16 }}>{t("config.section.llm")}</h2>
              <span className="tag t-ok"><span className="dot" />{t("config.llm.connected", { ms: 412 })}</span>
            </div>
            <p className="mu" style={{ fontSize: 13, margin: "4px 0 6px" }}>{t("config.llm.subtitle")}</p>
            <div className="set">
              <div className="l"><b>{t("config.llm.endpointTitle")}</b><span>{t("config.llm.endpointDesc")}</span></div>
              <label className="fld mono">
                <input type="text" defaultValue="http://llm.internal:8000/v1" aria-label={t("config.llm.endpointTitle")} />
              </label>
            </div>
            <div className="set">
              <div className="l"><b>{t("config.llm.modelTitle")}</b><span>{t("config.llm.modelDesc")}</span></div>
              <span className="fld mono">qwen2.5-coder-32b-instruct ▾</span>
            </div>
            <div className="set">
              <div className="l"><b>{t("config.llm.temperatureTitle")}</b><span>{t("config.llm.temperatureDesc")}</span></div>
              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <input type="range" min="0" max="1" step="0.1" defaultValue="0.2" aria-label={t("config.llm.temperatureTitle")} style={{ accentColor: "var(--accent)", width: 160 }} />
                <span className="mono">0,2</span>
              </div>
            </div>
            <div className="set">
              <div className="l"><b>{t("config.llm.maxTokensTitle")}</b><span>{t("config.llm.maxTokensDesc")}</span></div>
              <span className="fld mono" style={{ minWidth: 120 }}>4096</span>
            </div>
            <div className="set">
              <div className="l"><b>{t("config.llm.resourcesTitle")}</b><span className="mono">1 × A100 40 GB · uso de GPU 62%</span></div>
              <div className="m" role="progressbar" aria-valuenow={62} aria-valuemin={0} aria-valuemax={100} aria-label={t("config.llm.resourcesTitle")}>
                <i style={{ width: "62%" }} />
              </div>
            </div>
            {LLM_SWITCHES.map((tog) => (
              <div className="set" key={tog.id}>
                <div className="l"><b>{t(tog.titleKey)}</b><span>{t(tog.descKey)}</span></div>
                <Switch id={tog.id} label={t(tog.titleKey)} />
              </div>
            ))}
            <div style={{ display: "flex", gap: 10, marginTop: 14 }}>
              <button type="button" className="btn sm">{t("config.llm.testConnection")}</button>
              <button type="button" className="btn sm">{t("config.llm.viewLog")}</button>
            </div>
          </section>

          <section className="card" id="politicas" aria-labelledby="h-pol">
            <h2 id="h-pol" style={{ fontSize: 16 }}>{t("config.section.policy")}</h2>
            <p className="mu" style={{ fontSize: 13, margin: "4px 0 8px" }}>{t("config.policy.subtitle")}</p>
            <div className="scroll">
              <div className="tr h" style={{ gridTemplateColumns: "130px 1.6fr 100px 110px", minWidth: 560 }}>
                <span>{t("config.policy.headerSeverity")}</span>
                <span>{t("config.policy.headerAction")}</span>
                <span>{t("config.policy.headerSla")}</span>
                <span>{t("config.policy.headerBlock")}</span>
              </div>
              {POLICIES.map((p) => (
                <div className="tr" key={p.id} style={{ gridTemplateColumns: "130px 1.6fr 100px 110px", minWidth: 560 }}>
                  <span><span className={`sev ${p.sev}`}>{t(`severity.${p.sevKey}`)}</span></span>
                  <span>{t(p.actionKey)}</span>
                  <span className="mono">{t(p.slaKey)}</span>
                  <Switch id={p.id} label={t(p.actionKey)} />
                </div>
              ))}
            </div>
          </section>

          <section className="card" id="integraciones" aria-labelledby="h-int">
            <h2 id="h-int" style={{ fontSize: 16 }}>{t("config.section.integrations")}</h2>
            <p className="mu" style={{ fontSize: 13, margin: "4px 0 14px" }}>{t("config.integrations.subtitle")}</p>
            <div className="ig">
              {INTEGRATIONS.map((i) => (
                <div className="ic-card" key={i.name}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <b>{i.name}</b>
                    <span className={`tag ${i.connected ? "t-ok" : ""}`}>
                      {i.connected ? t("config.integrations.connected") : t("config.integrations.notConnected")}
                    </span>
                  </div>
                  <span className={i.connected ? "mu mono" : "mu"} style={{ fontSize: 12 }}>{i.subtitle}</span>
                  <button type="button" className="btn sm" style={{ alignSelf: "flex-start" }}>{t(i.ctaKey)}</button>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </>
  );
}

const ENGINE_TOGGLES: Toggle[] = [
  { id: "sast", titleKey: "config.engine.sastTitle", descKey: "config.engine.sastDesc" },
  { id: "sca",  titleKey: "config.engine.scaTitle",  descKey: "config.engine.scaDesc" },
  { id: "push", titleKey: "config.engine.pushTitle", descKey: "config.engine.pushDesc" },
  { id: "pr",   titleKey: "config.engine.prTitle",   descKey: "config.engine.prDesc" },
];

const LLM_SWITCHES: Toggle[] = [
  { id: "syntaxGate", titleKey: "config.llm.requireSyntaxTitle", descKey: "config.llm.requireSyntaxDesc" },
  { id: "testGate",   titleKey: "config.llm.runTestsTitle",      descKey: "config.llm.runTestsDesc" },
  { id: "airgap",     titleKey: "config.llm.blockInternetTitle", descKey: "config.llm.blockInternetDesc" },
];

const POLICIES = [
  { id: "blockCritical", sev: "crit", sevKey: "critical", actionKey: "config.policy.actionCrit", slaKey: "config.policy.slaCrit" },
  { id: "blockHigh",     sev: "high", sevKey: "high",     actionKey: "config.policy.actionHigh", slaKey: "config.policy.slaHigh" },
  { id: "blockMedium",   sev: "med",  sevKey: "medium",   actionKey: "config.policy.actionMed",  slaKey: "config.policy.slaMed" },
  { id: "blockLow",      sev: "low",  sevKey: "low",      actionKey: "config.policy.actionLow",  slaKey: "config.policy.slaLow" },
];

const INTEGRATIONS = [
  { name: "GitHub",         connected: true,  subtitle: "lumen-health · 1 repositorio", ctaKey: "config.integrations.manage" },
  { name: "GitHub Actions", connected: true,  subtitle: "runner-01 · v0.9.2 · en línea", ctaKey: "config.integrations.viewRunners" },
  { name: "Slack",          connected: true,  subtitle: "#seguridad · críticos y altos", ctaKey: "config.integrations.manage" },
  { name: "GitLab",         connected: false, subtitle: "Repos y pipelines de GitLab CI.", ctaKey: "config.integrations.connect" },
  { name: "Jira",           connected: false, subtitle: "Crear tickets por hallazgo.", ctaKey: "config.integrations.connect" },
  { name: "Webhooks",       connected: true,  subtitle: "https://hooks.lumen.internal/sec", ctaKey: "config.integrations.addWebhook" },
];
