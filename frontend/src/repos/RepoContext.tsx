import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { repositoriesApi } from "../api/endpoints";
import type { ConnectedRepository } from "../api/types";
import { useAuth } from "../auth/AuthProvider";

type RepoState =
  | { status: "loading" }
  | { status: "ready"; connected: ConnectedRepository[]; selected: ConnectedRepository | null }
  | { status: "error"; message: string };

type RepoValue = RepoState & {
  select: (repoId: string | null) => void;
  reload: () => Promise<void>;
};

const RepoContext = createContext<RepoValue | null>(null);
const SELECTED_KEY = "mendra:selectedRepoId";

export function RepoProvider({ children }: { children: ReactNode }) {
  const { status: authStatus } = useAuth();
  const [state, setState] = useState<RepoState>({ status: "loading" });

  const reload = useCallback(async () => {
    if (authStatus !== "authenticated") return;
    setState({ status: "loading" });
    try {
      const resp = await repositoriesApi.listConnected();
      const connected = resp.items;
      let storedId: string | null = null;
      try {
        storedId = localStorage.getItem(SELECTED_KEY);
      } catch {
        /* ignore */
      }
      const selected =
        connected.find((r) => r.id === storedId) ?? connected[0] ?? null;
      setState({ status: "ready", connected, selected });
    } catch (err) {
      setState({
        status: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }, [authStatus]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const select = useCallback((repoId: string | null) => {
    setState((prev) => {
      if (prev.status !== "ready") return prev;
      const next = prev.connected.find((r) => r.id === repoId) ?? null;
      try {
        if (repoId) localStorage.setItem(SELECTED_KEY, repoId);
        else localStorage.removeItem(SELECTED_KEY);
      } catch {
        /* ignore */
      }
      return { ...prev, selected: next };
    });
  }, []);

  const value = useMemo<RepoValue>(() => ({ ...state, select, reload }), [state, select, reload]);
  return <RepoContext.Provider value={value}>{children}</RepoContext.Provider>;
}

export function useRepos(): RepoValue {
  const ctx = useContext(RepoContext);
  if (!ctx) throw new Error("useRepos must be used inside <RepoProvider>");
  return ctx;
}
