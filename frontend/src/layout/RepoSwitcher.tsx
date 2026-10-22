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
      <div className="repo" style={{ borderColor: "#5A1F31" }}>
        <span style={{ color: "#FF8CA0", fontSize: 12 }}>{t("repos.loadError")}</span>
      </div>
    );
  }

  const { connected, selected, select } = state;

  if (connected.length === 0) {
    return (
      <Link
        to="/repositories/add"
        className="repo"
        style={{
          borderColor: "var(--accent)",
          background: "var(--accent-bg)",
          color: "#fff",
          textAlign: "center",
          cursor: "pointer",
        }}
      >
        <span style={{ fontWeight: 500, fontSize: 13 }}>+ {t("repos.addFirst")}</span>
        <span className="mu" style={{ fontSize: 11 }}>{t("repos.addFirstHint")}</span>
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
        <span className="mu" style={{ fontSize: 11 }}>
          {selected?.provider ?? "—"} · {connected.length === 1
            ? t("repos.oneConnected")
            : t("repos.manyConnected", { n: connected.length })}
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
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                }}
              >
                <span className="mono" style={{ fontSize: 12.5 }}>{r.name}</span>
                <span className="mu" style={{ fontSize: 11 }}>
                  {r.provider}
                  {r.added_by_username ? ` · @${r.added_by_username}` : ""}
                </span>
              </button>
            );
          })}
          <Link
            to="/repositories/add"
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
