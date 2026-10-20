import { useEffect, useState } from "react";

type State<T> =
  | { status: "idle" | "loading"; data: null; error: null }
  | { status: "ok"; data: T; error: null }
  | { status: "error"; data: null; error: Error };

/** Minimal data-loading hook. No cache, no retry — just enough to wire pages
 *  to the backend without pulling in a query library. */
export function useAsync<T>(fetcher: () => Promise<T>, deps: unknown[] = []): State<T> & {
  reload: () => void;
} {
  const [state, setState] = useState<State<T>>({ status: "loading", data: null, error: null });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setState({ status: "loading", data: null, error: null });
    fetcher()
      .then((data) => {
        if (!cancelled) setState({ status: "ok", data, error: null });
      })
      .catch((err) => {
        if (!cancelled)
          setState({ status: "error", data: null, error: err instanceof Error ? err : new Error(String(err)) });
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  return { ...state, reload: () => setTick((t) => t + 1) };
}
