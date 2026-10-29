import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useI18n } from "../i18n";

export type ConfirmOptions = {
  title: string;
  body?: string;
  confirmLabel: string;
  tone?: "primary" | "danger";
  /** Asks for free text (e.g. a reason). The result carries what was typed. */
  input?: { label: string; placeholder?: string };
};

type Result = { ok: boolean; value: string };

/**
 * Promise-based replacement for window.confirm / window.prompt, rendered with
 * the dashboard's own styling. Returns `[confirm, dialog]`: await `confirm()`
 * and render `dialog` once in the calling component.
 */
export function useConfirm(): [(opts: ConfirmOptions) => Promise<Result>, ReactNode] {
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);
  const resolver = useRef<((r: Result) => void) | null>(null);

  const confirm = useCallback((o: ConfirmOptions) => {
    setOpts(o);
    return new Promise<Result>((resolve) => { resolver.current = resolve; });
  }, []);

  const close = useCallback((r: Result) => {
    resolver.current?.(r);
    resolver.current = null;
    setOpts(null);
  }, []);

  return [confirm, opts ? <Dialog opts={opts} onClose={close} /> : null];
}

function Dialog({ opts, onClose }: { opts: ConfirmOptions; onClose: (r: Result) => void }) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);
  const [value, setValue] = useState("");

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    // jsdom (tests) has no showModal; fall back to a plain open dialog.
    if (typeof el.showModal === "function") el.showModal();
    else el.setAttribute("open", "");
  }, []);

  return (
    <dialog
      ref={ref}
      className="modal"
      aria-labelledby="modal-title"
      onCancel={(e) => { e.preventDefault(); onClose({ ok: false, value: "" }); }}
      onClick={(e) => { if (e.target === ref.current) onClose({ ok: false, value: "" }); }}
    >
      <form
        method="dialog"
        onSubmit={(e) => { e.preventDefault(); onClose({ ok: true, value: value.trim() }); }}
      >
        <h2 id="modal-title">{opts.title}</h2>
        {opts.body && <p>{opts.body}</p>}
        {opts.input && (
          <label className="modal-field">
            <span>{opts.input.label}</span>
            <textarea
              autoFocus
              value={value}
              placeholder={opts.input.placeholder}
              onChange={(e) => setValue(e.target.value)}
            />
          </label>
        )}
        <div className="modal-actions">
          <button type="button" className="btn sm gh" onClick={() => onClose({ ok: false, value: "" })}>
            {t("common.cancel")}
          </button>
          <button type="submit" className={`btn sm ${opts.tone === "danger" ? "dng" : "pri"}`} autoFocus={!opts.input}>
            {opts.confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}
