import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { authApi, type AuthUser, type LoginPayload, type RegisterPayload } from "../api/auth";
import { ApiError } from "../api/client";

type Status = "loading" | "authenticated" | "anonymous";

type AuthValue = {
  status: Status;
  user: AuthUser | null;
  loginWithGitLab: (next?: string) => void;
  loginWithPassword: (body: LoginPayload) => Promise<AuthUser>;
  register: (body: RegisterPayload) => Promise<AuthUser>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
};

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>("loading");
  const [user, setUser] = useState<AuthUser | null>(null);

  const reload = useCallback(async () => {
    try {
      const u = await authApi.me();
      setUser(u);
      setStatus("authenticated");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setStatus("anonymous");
      } else {
        // Network / backend down. Treat as anonymous so the login screen renders;
        // retrying after login will surface the real error naturally.
        setUser(null);
        setStatus("anonymous");
      }
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  const loginWithGitLab = useCallback((next?: string) => {
    // Full-page nav because OAuth needs the browser to leave the SPA.
    window.location.href = authApi.gitlabLoginUrl(next);
  }, []);

  const loginWithPassword = useCallback(async (body: LoginPayload) => {
    const u = await authApi.login(body);
    setUser(u);
    setStatus("authenticated");
    return u;
  }, []);

  const register = useCallback(async (body: RegisterPayload) => {
    const u = await authApi.register(body);
    setUser(u);
    setStatus("authenticated");
    return u;
  }, []);

  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      /* ignore — we'll clear local state anyway */
    }
    // Drop the per-account repo selection so the next account doesn't inherit
    // the prior user's selected repo and read as "the account I had before".
    try {
      localStorage.removeItem("mendra:selectedRepoId");
    } catch {
      /* ignore */
    }
    setUser(null);
    setStatus("anonymous");
  }, []);

  return (
    <AuthContext.Provider
      value={{ status, user, loginWithGitLab, loginWithPassword, register, logout, reload }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
