import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";

export function RepoSwitcher() {
  const { t } = useI18n();
  const state = useRepos();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  // Click-outside dismiss
  useEffect(() => {
    if (!open) return;
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onClick);
    return () => document.removeEventListener("mousedown", onClick);
  }, [open]);

  if (state.status === "loading") {
    return (
      <div className="repo">
        <span className="mu" style={{ fontSize: 12 }}>{t("common.loading")}</span>
      </div>
    );
  }
  if (state.status === "error") {
    return (
      <div className="repo" style={{ borderColor: "var(--error-border)" }}>
        <span style={{ color: "var(--error-text)", fontSize: 12 }}>{t("repos.loadError")}</span>
      </div>
    );
  }

  const { connected, selected, select } = state;

  if (connected.length === 0) {
    return (
      <Link
        to="/onboarding"
        className="repo"
        style={{
          borderColor: "var(--accent)",
          background: "var(--accent-bg)",
          color: "var(--accent)",
          textAlign: "center",
          cursor: "pointer",
        }}
      >
        <span style={{ fontWeight: 500, fontSize: 13 }}>+ {t("repos.addFirst")}</span>
      </Link>
    );
  }

  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button
        type="button"
        className="repo"
        style={{
          width: "100%",
          textAlign: "left",
          cursor: "pointer",
          border: open ? "1px solid var(--accent)" : "1px solid var(--border)",
          background: "var(--panel)",
          color: "inherit",
          font: "inherit",
        }}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <span className="mono" style={{ fontSize: 12.5, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {selected?.name ?? t("repos.pickOne")}
          </span>
          <span style={{ color: "var(--muted)", fontSize: 10, marginLeft: 6 }}>▾</span>
        </span>
      </button>

      {open && (
        <div
          role="listbox"
          style={{
            position: "absolute",
            top: "calc(100% + 4px)",
            left: 0,
            right: 0,
            background: "var(--panel)",
            border: "1px solid var(--border-strong)",
            borderRadius: 8,
            boxShadow: "0 6px 20px rgba(0,0,0,.4)",
            padding: 6,
            zIndex: 10,
            maxHeight: 320,
            overflowY: "auto",
          }}
        >
          {connected.map((r) => {
            const isActive = r.id === selected?.id;
            return (
              <button
                key={r.id}
                type="button"
                onClick={() => {
                  select(r.id);
                  setOpen(false);
                }}
                style={{
                  width: "100%",
                  textAlign: "left",
                  padding: "8px 10px",
                  borderRadius: 6,
                  border: 0,
                  background: isActive ? "var(--accent-bg)" : "transparent",
                  color: "inherit",
                  cursor: "pointer",
                  font: "inherit",
                }}
              >
                <span className="mono" style={{ fontSize: 12.5 }}>{r.name}</span>
              </button>
            );
          })}
          <Link
            to="/onboarding"
            onClick={() => setOpen(false)}
            style={{
              display: "block",
              padding: "8px 10px",
              borderRadius: 6,
              color: "var(--accent-weak)",
              fontSize: 12.5,
              borderTop: "1px solid var(--border)",
              marginTop: 4,
            }}
          >
            + {t("repos.addMore")}
          </Link>
        </div>
      )}
    </div>
  );
}
