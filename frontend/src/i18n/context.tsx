import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { en, type Dictionary } from "./en";
import { es } from "./es";

export type Locale = "en" | "es";

type Dicts = Record<Locale, Dictionary>;

const DICTS: Dicts = { en, es };

const STORAGE_KEY = "mendra:lang";

type I18nValue = {
  locale: Locale;
  setLocale: (l: Locale) => void;
  t: (key: string, params?: Record<string, string | number>) => string;
  /** Pick singular/plural form from a dict entry shaped {one, many} and interpolate {n} */
  plural: (key: string, n: number, extraParams?: Record<string, string | number>) => string;
  /** "3 min ago" / "hace 3 min" using Intl.RelativeTimeFormat */
  rel: (iso: string | null | undefined) => string;
  /** Short date, e.g. "15 Oct" / "15 oct" */
  shortDate: (iso: string | null | undefined) => string;
  /** Date + time, e.g. "30 nov 14:22" */
  dateTime: (iso: string | null | undefined) => string;
  /** Format a number with locale-aware thousands separator */
  num: (n: number, opts?: Intl.NumberFormatOptions) => string;
};

const I18nContext = createContext<I18nValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => readStoredLocale());

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l);
    try {
      localStorage.setItem(STORAGE_KEY, l);
    } catch {
      /* localStorage unavailable (SSR, private mode) */
    }
  }, []);

  const value = useMemo<I18nValue>(() => {
    const dict = DICTS[locale];
    const bcp47 = locale === "es" ? "es-AR" : "en-US";

    const t = (key: string, params?: Record<string, string | number>) => {
      const raw = lookup(dict, key);
      if (typeof raw !== "string") {
        // Dev aid: surface the missing/mis-shaped key rather than render object [object Object]
        if (import.meta.env.DEV) console.warn(`[i18n] not a string: ${key}`);
        return key;
      }
      return interpolate(raw, params);
    };

    const plural = (key: string, n: number, extra?: Record<string, string | number>) => {
      const entry = lookup(dict, key);
      if (!entry || typeof entry !== "object" || !("one" in entry) || !("many" in entry)) {
        if (import.meta.env.DEV) console.warn(`[i18n] not a plural entry: ${key}`);
        return key;
      }
      const form = n === 1 ? (entry as { one: string }).one : (entry as { many: string }).many;
      return interpolate(form, { n, ...(extra ?? {}) });
    };

    const relFmt = new Intl.RelativeTimeFormat(bcp47, { numeric: "auto" });
    const rel = (iso: string | null | undefined) => {
      if (!iso) return "—";
      const diffSec = (new Date(iso).getTime() - Date.now()) / 1000;
      const abs = Math.abs(diffSec);
      if (abs < 60) return relFmt.format(Math.round(diffSec), "second");
      if (abs < 3600) return relFmt.format(Math.round(diffSec / 60), "minute");
      if (abs < 86400) return relFmt.format(Math.round(diffSec / 3600), "hour");
      return relFmt.format(Math.round(diffSec / 86400), "day");
    };

    const dateFmt = new Intl.DateTimeFormat(bcp47, { day: "numeric", month: "short" });
    const shortDate = (iso: string | null | undefined) => (iso ? dateFmt.format(new Date(iso)) : "—");

    const dateTimeFmt = new Intl.DateTimeFormat(bcp47, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
    const dateTime = (iso: string | null | undefined) => (iso ? dateTimeFmt.format(new Date(iso)) : "—");

    const num = (n: number, opts?: Intl.NumberFormatOptions) =>
      new Intl.NumberFormat(bcp47, opts).format(n);

    return { locale, setLocale, t, plural, rel, shortDate, dateTime, num };
  }, [locale, setLocale]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used inside <I18nProvider>");
  return ctx;
}

// ── helpers ────────────────────────────────────────────────────────────────

function readStoredLocale(): Locale {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "en" || v === "es") return v;
  } catch {
    /* ignore */
  }
  return "en"; // English by default — switchable from Settings.
}

function lookup(dict: Dictionary, key: string): unknown {
  const parts = key.split(".");
  let cur: unknown = dict;
  for (const p of parts) {
    if (cur && typeof cur === "object" && p in (cur as Record<string, unknown>)) {
      cur = (cur as Record<string, unknown>)[p];
    } else {
      return undefined;
    }
  }
  return cur;
}

function interpolate(tpl: string, params?: Record<string, string | number>): string {
  if (!params) return tpl;
  return tpl.replace(/\{(\w+)\}/g, (_, k) => (k in params ? String(params[k]) : `{${k}}`));
}
