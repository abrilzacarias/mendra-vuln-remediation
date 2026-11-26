import { api } from "./client";

export type AuthUser = {
  id: string;
  username: string;
  email: string | null;
  name: string | null;
  avatar_url: string | null;
  // False for a freshly registered email account until it links GitLab.
  has_gitlab: boolean;
};

export type RegisterPayload = { email: string; password: string; name?: string };
export type LoginPayload = { email: string; password: string };

export const authApi = {
  me: () => api.get<AuthUser>("/api/v1/auth/me"),
  register: (body: RegisterPayload) => api.post<AuthUser>("/api/v1/auth/register", body),
  login: (body: LoginPayload) => api.post<AuthUser>("/api/v1/auth/login", body),
  logout: () => api.post<{ status: string }>("/api/v1/auth/logout", {}),
  gitlabLoginUrl: (next?: string) =>
    `/api/v1/auth/gitlab/login${next ? `?next=${encodeURIComponent(next)}` : ""}`,
};
