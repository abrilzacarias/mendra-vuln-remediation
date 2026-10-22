import { Navigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { useI18n } from "../i18n";

// ── SVG assets ─────────────────────────────────────────────────────────────

const ShieldLogo = (
  <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#8E84F7" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

const BigShield = (
  <svg width="280" height="280" viewBox="0 0 24 24" fill="none" stroke="#8E84F7" strokeWidth="0.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
    style={{ opacity: 0.14 }}>
    <path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6l-8-3Z" />
    <path d="m9 12 2 2 4-4" />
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
      aria-hidden={false}
      style={{
        flex: "1 1 460px",
        minHeight: "100vh",
        padding: "48px clamp(32px, 6vw, 72px)",
        background:
          "radial-gradient(1200px 600px at 20% -10%, #1E1A4A 0%, transparent 60%)," +
          "radial-gradient(900px 500px at 90% 110%, #0F1F18 0%, transparent 60%)," +
          "linear-gradient(180deg, #0A0D12 0%, #0D1117 100%)",
        borderRight: "1px solid #1E2530",
        position: "relative",
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
      }}
    >
      <header style={{ display: "flex", alignItems: "center", gap: 12 }}>
        {ShieldLogo}
        <div>
          <div style={{ fontSize: 18, fontWeight: 600, letterSpacing: "-0.01em" }}>Mendra</div>
          <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>self-hosted · v0.9</div>
        </div>
      </header>

      <div style={{
        marginTop: "auto",
        marginBottom: "auto",
        display: "flex",
        flexDirection: "column",
        gap: 40,
        maxWidth: 520,
      }}>
        <div>
          <h1 style={{
            fontSize: "clamp(28px, 3.4vw, 40px)",
            fontWeight: 600,
            lineHeight: 1.15,
            letterSpacing: "-0.02em",
            margin: 0,
          }}>
            {t("login.brandTagline")}
          </h1>
          <p className="mu" style={{ fontSize: 15, lineHeight: 1.55, marginTop: 14, maxWidth: 440 }}>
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
          <Feature
            icon={Icon.self}
            title={t("login.featureSelfHostedTitle")}
            body={t("login.featureSelfHostedBody")}
          />
          <Feature
            icon={Icon.cpu}
            title={t("login.featureLlmTitle")}
            body={t("login.featureLlmBody")}
          />
          <Feature
            icon={Icon.pr}
            title={t("login.featurePrTitle")}
            body={t("login.featurePrBody")}
          />
        </ul>
      </div>

      {/* Decorative shield watermark pinned to the bottom-right. Pointer-events none so it never blocks clicks. */}
      <div style={{
        position: "absolute",
        right: -40,
        bottom: -40,
        pointerEvents: "none",
      }}>
        {BigShield}
      </div>
    </section>
  );
}

function Feature({ icon, title, body }: { icon: React.ReactNode; title: string; body: string }) {
  return (
    <li style={{ display: "flex", gap: 14, alignItems: "flex-start" }}>
      <span
        style={{
          flex: "none",
          width: 36,
          height: 36,
          borderRadius: 8,
          border: "1px solid #3A3578",
          background: "#1A1740",
          color: "var(--accent-weak)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        {icon}
      </span>
      <div>
        <div style={{ fontWeight: 600, fontSize: 14 }}>{title}</div>
        <div className="mu" style={{ fontSize: 13, marginTop: 2, lineHeight: 1.5 }}>{body}</div>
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
        flex: "1 1 420px",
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
        maxWidth: 400,
        display: "flex",
        flexDirection: "column",
        gap: 24,
      }}>
        <div>
          <h2 style={{ fontSize: 24, fontWeight: 600, letterSpacing: "-0.01em", margin: 0 }}>
            {t("login.title")}
          </h2>
          <p className="mu" style={{ fontSize: 14, marginTop: 10, lineHeight: 1.55 }}>
            {t("login.subtitle")}
          </p>
        </div>

        <button
          type="button"
          className="btn ok w"
          onClick={onSignIn}
          disabled={loading}
          style={{ gap: 10 }}
        >
          {GitLabTanuki}
          {t("login.signInWithGitLab")}
        </button>

        <p className="mu" style={{ fontSize: 12, lineHeight: 1.6, textAlign: "left" }}>
          {t("login.privacyHint")}
        </p>
      </div>

      <footer
        className="mu mono"
        style={{
          position: "absolute",
          bottom: 20,
          right: 24,
          fontSize: 11,
          opacity: 0.6,
        }}
      >
        {t("login.footer", { year: new Date().getFullYear() })}
      </footer>
    </section>
  );
}
