import { Navigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { useI18n } from "../i18n";

// ── SVG assets ─────────────────────────────────────────────────────────────

const ShieldLogo = (
  <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="var(--accent-weak)" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

// Decorative scan motif for the brand pane — a radar-style sweep over concentric
// rings with tick marks and detected nodes. Evokes "scanning"; purely ornamental.
const scanTicks = Array.from({ length: 48 }, (_, i) => {
  const a = (i * 7.5 * Math.PI) / 180;
  const long = i % 4 === 0;
  const r1 = long ? 88 : 92;
  return (
    <line
      key={i}
      x1={100 + r1 * Math.cos(a)}
      y1={100 + r1 * Math.sin(a)}
      x2={100 + 96 * Math.cos(a)}
      y2={100 + 96 * Math.sin(a)}
      opacity={long ? 0.4 : 0.22}
    />
  );
});

const ScanRings = (
  <svg width="460" height="460" viewBox="0 0 200 200" fill="none" aria-hidden="true">
    <defs>
      <radialGradient id="scanGlow" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stopColor="var(--accent-weak)" stopOpacity="0.16" />
        <stop offset="65%" stopColor="var(--accent-weak)" stopOpacity="0" />
      </radialGradient>
      <linearGradient id="scanSweep" x1="100" y1="100" x2="30" y2="30" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="var(--accent-weak)" stopOpacity="0.3" />
        <stop offset="100%" stopColor="var(--accent-weak)" stopOpacity="0" />
      </linearGradient>
    </defs>

    <circle cx="100" cy="100" r="96" fill="url(#scanGlow)" />

    {/* radar sweep wedge */}
    <path className="radar-sweep" d="M100 100 L100 4 A96 96 0 0 0 32 32 Z" fill="url(#scanSweep)" />

    <g stroke="var(--accent-weak)" strokeWidth="0.5">
      <circle cx="100" cy="100" r="32" opacity="0.5" />
      <circle cx="100" cy="100" r="58" opacity="0.32" />
      <circle cx="100" cy="100" r="84" opacity="0.2" />
      <circle cx="100" cy="100" r="96" opacity="0.14" />
    </g>

    <g stroke="var(--accent-weak)" strokeWidth="0.6">{scanTicks}</g>

    <path d="M100 8v26M100 166v26M8 100h26M166 100h26" stroke="var(--accent-weak)" strokeWidth="0.5" opacity="0.18" />

    {/* detected nodes — blip as the sweep passes */}
    <g fill="var(--accent-weak)" stroke="none">
      <circle className="radar-blip" cx="139" cy="72" r="1.8" style={{ animationDelay: "0.2s" }} />
      <circle className="radar-blip" cx="70" cy="135" r="1.4" style={{ animationDelay: "2.1s" }} />
      <circle className="radar-blip" cx="132" cy="140" r="1.1" style={{ animationDelay: "3.0s" }} />
      <circle cx="100" cy="100" r="2.6" opacity="0.8" />
    </g>
  </svg>
);

const GitLabTanuki = (
  <svg width="18" height="18" viewBox="0 0 36 36" aria-hidden="true">
    <path d="M35.6 15 32 3.9c-.3-.9-1.6-.9-1.9 0L26.6 15H9.4L5.8 3.9c-.3-.9-1.6-.9-1.9 0L.4 15c-.3.9 0 1.8.7 2.3L18 32l17-14.7c.7-.5 1-1.5.6-2.3Z" fill="#FC6D26" />
  </svg>
);

const Icon = {
  self: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="3" y="4" width="18" height="12" rx="2" />
      <path d="M8 20h8M12 16v4" />
    </svg>
  ),
  cpu: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="4" y="4" width="16" height="16" rx="2" />
      <rect x="9" y="9" width="6" height="6" />
      <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" />
    </svg>
  ),
  pr: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="6" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <circle cx="18" cy="18" r="2.5" />
      <path d="M6 8.5v7M18 9v6M18 9a3 3 0 0 0-3-3h-3" />
    </svg>
  ),
};

// ── page ───────────────────────────────────────────────────────────────────

export function LoginPage() {
  const { status, login, user } = useAuth();

  if (status === "authenticated" && user) {
    return <Navigate to="/dashboard" replace />;
  }

  return (
    <div style={{
      minHeight: "100vh",
      display: "flex",
      flexWrap: "wrap",
      background: "var(--bg)",
      color: "var(--text)",
    }}>
      <BrandPane />
      <FormPane onSignIn={login} loading={status === "loading"} />
    </div>
  );
}

// ── left pane ──────────────────────────────────────────────────────────────

function BrandPane() {
  const { t } = useI18n();

  return (
    <section
      style={{
        flex: "1.1 1 480px",
        minHeight: "100vh",
        padding: "40px clamp(32px, 6vw, 80px)",
        background:
          "radial-gradient(1000px 520px at 10% -10%, rgba(124,107,247,0.22) 0%, transparent 55%)," +
          "radial-gradient(760px 480px at 95% 115%, rgba(124,107,247,0.10) 0%, transparent 60%)," +
          "linear-gradient(180deg, var(--bg) 0%, var(--panel) 100%)",
        borderRight: "1px solid var(--border)",
        position: "relative",
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
      }}
    >
      <div style={{
        position: "absolute",
        right: -90,
        bottom: -90,
        pointerEvents: "none",
        filter: "drop-shadow(0 0 40px rgba(124,107,247,0.25))",
      }}>
        {ScanRings}
      </div>

      <header style={{ position: "relative", display: "flex", alignItems: "center", gap: 10 }}>
        {ShieldLogo}
        <div style={{ fontSize: 17, fontWeight: 600, letterSpacing: "-0.01em" }}>Mendra</div>
      </header>

      <div style={{
        position: "relative",
        marginTop: "auto",
        marginBottom: "auto",
        display: "flex",
        flexDirection: "column",
        gap: 36,
        maxWidth: 480,
      }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <h1 style={{
            fontSize: "clamp(27px, 3.2vw, 38px)",
            fontWeight: 600,
            lineHeight: 1.18,
            letterSpacing: "-0.02em",
            margin: 0,
          }}>
            {t("login.brandTagline")}
          </h1>
          <p style={{
            fontSize: 15,
            lineHeight: 1.6,
            color: "var(--muted)",
            margin: 0,
          }}>
            {t("login.brandSubtitle")}
          </p>
        </div>

        <ul style={{
          listStyle: "none",
          margin: 0,
          padding: 0,
          display: "flex",
          flexDirection: "column",
          gap: 18,
        }}>
          <Feature icon={Icon.self} title={t("login.featureSelfHostedTitle")} desc={t("login.featureSelfHostedDesc")} />
          <Feature icon={Icon.cpu} title={t("login.featureLlmTitle")} desc={t("login.featureLlmDesc")} />
          <Feature icon={Icon.pr} title={t("login.featurePrTitle")} desc={t("login.featurePrDesc")} />
        </ul>
      </div>
    </section>
  );
}

function Feature({ icon, title, desc }: { icon: React.ReactNode; title: string; desc: string }) {
  return (
    <li style={{ display: "flex", gap: 14, alignItems: "flex-start" }}>
      <span
        style={{
          flex: "none",
          width: 38,
          height: 38,
          borderRadius: 9,
          border: "1px solid var(--border-strong)",
          background: "var(--accent-bg)",
          color: "var(--accent-weak)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        {icon}
      </span>
      <div style={{ display: "flex", flexDirection: "column", gap: 2, paddingTop: 1 }}>
        <div style={{ fontWeight: 600, fontSize: 14.5 }}>{title}</div>
        <div style={{ fontSize: 13, lineHeight: 1.5, color: "var(--muted)" }}>{desc}</div>
      </div>
    </li>
  );
}

// ── right pane (login form) ────────────────────────────────────────────────

function FormPane({ onSignIn, loading }: { onSignIn: () => void; loading: boolean }) {
  const { t } = useI18n();

  return (
    <section
      style={{
        position: "relative",
        flex: "1 1 400px",
        minHeight: "100vh",
        padding: "48px clamp(24px, 5vw, 64px)",
        display: "flex",
        flexDirection: "column",
        justifyContent: "center",
        alignItems: "center",
      }}
    >
      <div style={{
        width: "100%",
        maxWidth: 360,
        display: "flex",
        flexDirection: "column",
        gap: 28,
      }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <h2 style={{ fontSize: 24, fontWeight: 600, letterSpacing: "-0.01em", margin: 0 }}>
            {t("login.title")}
          </h2>
          <p style={{ fontSize: 14.5, lineHeight: 1.55, color: "var(--muted)", margin: 0 }}>
            {t("login.subtitle")}
          </p>
        </div>

        <button
          type="button"
          className="btn ok w"
          onClick={onSignIn}
          disabled={loading}
          style={{ gap: 10, height: 44, fontSize: 14.5 }}
        >
          {GitLabTanuki}
          {t("login.signInWithGitLab")}
        </button>
      </div>

      <p style={{
        position: "absolute",
        bottom: 28,
        left: 0,
        right: 0,
        fontSize: 12.5,
        lineHeight: 1.5,
        color: "var(--dim)",
        margin: 0,
        textAlign: "center",
      }}>
        {t("login.footer")}
      </p>
    </section>
  );
}
