import { useCallback, useEffect, useRef, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { useI18n, type Locale } from "../i18n";

const ShieldLogo = (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--accent-weak)" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

const CheckIcon = (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m5 12 4.5 4.5L19 7" />
  </svg>
);

const SunIcon = (
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
  </svg>
);

const MoonIcon = (
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
  </svg>
);

function usePrefersReducedMotion() {
  const [reduce, setReduce] = useState(false);
  useEffect(() => {
    const m = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setReduce(m.matches);
    sync();
    m.addEventListener("change", sync);
    return () => m.removeEventListener("change", sync);
  }, []);
  return reduce;
}

function hexToRgb(hex: string): string {
  let h = hex.trim().replace("#", "");
  if (h.length === 3) h = h.split("").map((c) => c + c).join("");
  const n = parseInt(h, 16);
  if (Number.isNaN(n)) return "124,107,247";
  return `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`;
}

// A drifting constellation that reacts to the pointer — an evolution of the
// login page's "detected nodes" motif. Particles link to each other and to the
// cursor; near the pointer they're gently nudged. Colour tracks the --accent
// token so it adapts to the active theme. Disabled under reduced-motion.
function ParticleField({ reduce, theme }: { reduce: boolean; theme: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const colorRef = useRef("124,107,247");
  const alphaRef = useRef(1);

  useEffect(() => {
    const el = canvasRef.current ?? document.documentElement;
    const accent = getComputedStyle(el).getPropertyValue("--accent");
    colorRef.current = hexToRgb(accent || "#7c6bf7");
    alphaRef.current = theme === "light" ? 0.8 : 1;
  }, [theme]);

  useEffect(() => {
    if (reduce) return;
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    let w = 0;
    let h = 0;
    type P = { x: number; y: number; vx: number; vy: number };
    let parts: P[] = [];
    const mouse = { x: -9999, y: -9999, on: false };

    const resize = () => {
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.min(84, Math.max(28, Math.round((w * h) / 20000)));
      parts = Array.from({ length: count }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.22,
        vy: (Math.random() - 0.5) * 0.22,
      }));
    };
    resize();

    const onMove = (e: PointerEvent) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
      mouse.on = true;
    };
    const onLeave = () => {
      mouse.on = false;
      mouse.x = -9999;
      mouse.y = -9999;
    };

    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", onMove, { passive: true });
    window.addEventListener("pointerleave", onLeave);

    const LINK = 132;
    const LINK2 = LINK * LINK;
    const MR = 180;
    const MR2 = MR * MR;
    let raf = 0;

    const step = () => {
      const rgb = colorRef.current;
      const a = alphaRef.current;
      ctx.clearRect(0, 0, w, h);

      for (const p of parts) {
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) { p.x = 0; p.vx *= -1; }
        else if (p.x > w) { p.x = w; p.vx *= -1; }
        if (p.y < 0) { p.y = 0; p.vy *= -1; }
        else if (p.y > h) { p.y = h; p.vy *= -1; }

        if (mouse.on) {
          const dx = mouse.x - p.x;
          const dy = mouse.y - p.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < MR2 && d2 > 4) {
            const d = Math.sqrt(d2);
            const f = ((MR - d) / MR) * 0.04;
            p.vx += (dx / d) * f;
            p.vy += (dy / d) * f;
          }
        }
        // friction + speed clamp so the field stays calm
        p.vx *= 0.99;
        p.vy *= 0.99;
        const sp = Math.hypot(p.vx, p.vy);
        if (sp > 0.6) { p.vx = (p.vx / sp) * 0.6; p.vy = (p.vy / sp) * 0.6; }
      }

      for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        for (let j = i + 1; j < parts.length; j++) {
          const q = parts[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < LINK2) {
            ctx.strokeStyle = `rgba(${rgb},${(1 - d2 / LINK2) * 0.42 * a})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.stroke();
          }
        }
        if (mouse.on) {
          const dx = p.x - mouse.x;
          const dy = p.y - mouse.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < MR2) {
            ctx.strokeStyle = `rgba(${rgb},${(1 - d2 / MR2) * 0.55 * a})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(mouse.x, mouse.y);
            ctx.stroke();
          }
        }
        ctx.fillStyle = `rgba(${rgb},${0.7 * a})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, 1.5, 0, Math.PI * 2);
        ctx.fill();
      }

      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerleave", onLeave);
    };
  }, [reduce]);

  return <canvas className="lp-particles" ref={canvasRef} aria-hidden="true" />;
}

export function LandingPage() {
  const { t, locale, setLocale } = useI18n();
  const { status } = useAuth();
  const authed = status === "authenticated";

  if (authed) return <Navigate to="/dashboard" replace />;

  const rootRef = useRef<HTMLDivElement>(null);
  const reduce = usePrefersReducedMotion();

  const [theme, setTheme] = useState<string>(
    () => document.documentElement.getAttribute("data-theme") ?? "dark",
  );
  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("mendra-theme", next);
      return next;
    });
  }, []);

  // Card parallax: feed the pointer into CSS vars (no re-render per move).
  useEffect(() => {
    if (reduce) return;
    const el = rootRef.current;
    if (!el) return;
    let frame = 0;
    const onMove = (e: PointerEvent) => {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const r = el.getBoundingClientRect();
        el.style.setProperty("--px", ((e.clientX - r.left) / r.width).toFixed(4));
        el.style.setProperty("--py", ((e.clientY - r.top) / r.height).toFixed(4));
      });
    };
    const onLeave = () => {
      el.style.setProperty("--px", "0.5");
      el.style.setProperty("--py", "0.5");
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    window.addEventListener("pointerleave", onLeave);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerleave", onLeave);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [reduce]);

  const ctaTo = authed ? "/dashboard" : "/login";
  const ctaLabel = authed ? t("landing.navDashboard") : t("landing.heroCta");

  return (
    <div className="lp" ref={rootRef}>
      <ParticleField reduce={reduce} theme={theme} />

      <div className="lp-shell">
        <nav className="lp-nav">
          <div className="lp-brand">{ShieldLogo} Mendra</div>
          <div className="lp-nav-right">
            <div className="seg lp-lang" role="group" aria-label={t("landing.language")}>
              {(["en", "es"] as const).map((loc) => (
                <button
                  key={loc}
                  type="button"
                  className={locale === loc ? "on" : ""}
                  aria-pressed={locale === loc}
                  onClick={() => setLocale(loc as Locale)}
                >
                  {loc.toUpperCase()}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="lp-icon"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? t("landing.switchToLight") : t("landing.switchToDark")}
              title={theme === "dark" ? t("landing.switchToLight") : t("landing.switchToDark")}
            >
              {theme === "dark" ? SunIcon : MoonIcon}
            </button>
            <Link className="btn sm" to={ctaTo}>{ctaLabel}</Link>
          </div>
        </nav>

        <header className="lp-hero">
          <div className="lp-hero-copy">
            <span className="lp-eyebrow">{t("landing.eyebrow")}</span>
            <h1 className="lp-h1">{t("landing.heroTitle")}</h1>
            <p className="lp-lede">{t("landing.heroLede")}</p>
            <div className="lp-actions">
              <Link className="btn pri" to={ctaTo}>{ctaLabel}</Link>
              <a className="btn gh" href="#how">{t("landing.heroSecondary")}</a>
            </div>
          </div>
          <PrArtifact />
        </header>
      </div>

      <section className="lp-sec lp-problem">
        <div className="lp-shell">
          <div className="lp-sec-head">
            <h2 className="lp-h2">{t("landing.problemTitle")}</h2>
          </div>
          <p>{t("landing.problemBody")}</p>
        </div>
      </section>

      <section className="lp-sec" id="how">
        <div className="lp-shell">
          <div className="lp-sec-head">
            <h2 className="lp-h2">{t("landing.howTitle")}</h2>
            <p className="lp-sec-lede">{t("landing.howLede")}</p>
          </div>
          <ol className="lp-pipe">
            <Step n="1" cls="s-find" title={t("landing.step1Title")} body={t("landing.step1Body")} />
            <Step n="2" title={t("landing.step2Title")} body={t("landing.step2Body")} />
            <Step n="3" title={t("landing.step3Title")} body={t("landing.step3Body")} />
            <Step n="4" title={t("landing.step4Title")} body={t("landing.step4Body")} />
            <Step n="5" cls="s-pr" title={t("landing.step5Title")} body={t("landing.step5Body")} />
          </ol>
        </div>
      </section>

      <Showcase />

      <section className="lp-sec">
        <div className="lp-shell">
          <div className="lp-sec-head">
            <h2 className="lp-h2">{t("landing.trustTitle")}</h2>
            <p className="lp-sec-lede">{t("landing.trustLede")}</p>
          </div>
          <div className="lp-trust-grid">
            <Trust title={t("landing.trust1Title")} body={t("landing.trust1Body")} />
            <Trust title={t("landing.trust2Title")} body={t("landing.trust2Body")} />
            <Trust title={t("landing.trust3Title")} body={t("landing.trust3Body")} />
          </div>
        </div>
      </section>

      <section className="lp-cta">
        <div className="lp-shell">
          <h2 className="lp-h2">{t("landing.ctaTitle")}</h2>
          <p>{t("landing.ctaBody")}</p>
          <Link className="btn pri" to={ctaTo}>{ctaLabel}</Link>
        </div>
      </section>

      <footer className="lp-shell">
        <div className="lp-foot">
          <div className="lp-brand" style={{ fontSize: 15 }}>{ShieldLogo} Mendra</div>
          <span className="mono">{t("landing.footerNote")}</span>
        </div>
      </footer>
    </div>
  );
}

function Showcase() {
  const { t } = useI18n();
  const reduce = usePrefersReducedMotion();
  const shots = [
    { src: "/shots/dashboard.png", label: t("landing.shotDashLabel"), cap: t("landing.shotDashCap") },
    { src: "/shots/sast.png", label: t("landing.shotFindLabel"), cap: t("landing.shotFindCap") },
    { src: "/shots/finding.png", label: t("landing.shotFixLabel"), cap: t("landing.shotFixCap") },
    { src: "/shots/prdetail.png", label: t("landing.shotPrLabel"), cap: t("landing.shotPrCap") },
  ];
  const [active, setActive] = useState(0);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (reduce || paused) return;
    const id = window.setInterval(
      () => setActive((i) => (i + 1) % shots.length),
      4200,
    );
    return () => window.clearInterval(id);
  }, [reduce, paused, shots.length]);

  return (
    <section className="lp-sec lp-showcase" id="product">
      <div className="lp-shell">
        <div className="lp-sec-head">
          <h2 className="lp-h2">{t("landing.showcaseTitle")}</h2>
          <p className="lp-sec-lede">{t("landing.showcaseLede")}</p>
        </div>

        <div className="lp-tabs" role="tablist" aria-label={t("landing.showcaseTitle")}>
          {shots.map((s, idx) => (
            <button
              key={s.src}
              type="button"
              role="tab"
              aria-selected={active === idx}
              className={active === idx ? "on" : ""}
              onClick={() => setActive(idx)}
            >
              {s.label}
            </button>
          ))}
        </div>

        <figure
          className="lp-window"
          onMouseEnter={() => setPaused(true)}
          onMouseLeave={() => setPaused(false)}
        >
          <div className="lp-window-bar" aria-hidden="true">
            <span className="d" />
            <span className="d" />
            <span className="d" />
            <span className="lp-window-url mono">mendra · {shots[active].label.toLowerCase()}</span>
          </div>
          <div className="lp-window-view">
            {shots.map((s, idx) => (
              <img
                key={s.src}
                src={s.src}
                alt={s.label}
                loading="lazy"
                className={active === idx ? "on" : ""}
                aria-hidden={active !== idx}
              />
            ))}
          </div>
        </figure>
        <p className="lp-window-cap" aria-live="polite">{shots[active].cap}</p>
      </div>
    </section>
  );
}

function PrArtifact() {
  const { t } = useI18n();
  return (
    <div className="lp-art">
      <div className="lp-prcard">
        <div className="lp-pr-head">
          <span className="lp-pr-dot" />
          <span className="mono">{t("landing.artifactFile")}</span>
          <span className="lp-pr-sev">{t("landing.artifactSeverity")}</span>
        </div>
        <div className="lp-pr-meta">{t("landing.artifactCwe")}</div>
        <div className="lp-diff2" aria-hidden="true">
          <div className="rm"><span className="g">-</span><span>{"q = f\"SELECT * FROM users WHERE id = {uid}\""}</span></div>
          <div className="ad"><span className="g">+</span><span>{"q = \"SELECT * FROM users WHERE id = %s\""}</span></div>
          <div className="ad"><span className="g">+</span><span>{"cur.execute(q, (uid,))"}</span></div>
        </div>
        <div className="lp-pr-foot">
          <span className="lp-pr-check">{CheckIcon}</span>
          <div>
            <b>{t("landing.artifactReady")}</b>
            <br />
            <span>{t("landing.artifactGates")}</span>
          </div>
        </div>
      </div>
    </div>
  );
}

function Step({ n, cls, title, body }: { n: string; cls?: string; title: string; body: string }) {
  return (
    <li className={`lp-step${cls ? ` ${cls}` : ""}`}>
      <span className="lp-step-n">{n}</span>
      <div className="lp-step-b">
        <h3>{title}</h3>
        <p>{body}</p>
      </div>
    </li>
  );
}

function Trust({ title, body }: { title: string; body: string }) {
  return (
    <div className="lp-trust-item">
      <h3>{title}</h3>
      <p>{body}</p>
    </div>
  );
}
