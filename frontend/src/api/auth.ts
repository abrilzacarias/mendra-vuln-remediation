import { api } from "./client";

export type AuthUser = {
  id: string;
  username: string;
  email: string | null;
  name: string | null;
  avatar_url: string | null;
};

export const authApi = {
  me: () => api.get<AuthUser>("/api/v1/auth/me"),
  logout: () => api.post<{ status: string }>("/api/v1/auth/logout", {}),
  loginUrl: () => "/api/v1/auth/gitlab/login",
};
