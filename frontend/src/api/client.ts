/**
 * Thin fetch wrapper. The dev-server proxies `/api/*` to the FastAPI backend
 * on :8000 (see vite.config.ts); in production the dashboard is served from
 * the same origin as the API.
 */

export class ApiError extends Error {
  constructor(public status: number, message: string, public body?: unknown) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (import.meta.env.VITE_DEV_MOCK_API === "true") {
    const { mockRequest } = await import("./mockHandlers");
    return (await mockRequest(init?.method ?? "GET", path)) as T;
  }
  const resp = await fetch(path, {
    headers: { Accept: "application/json", ...(init?.headers ?? {}) },
    credentials: "include",
    ...init,
  });
  if (!resp.ok) {
    let body: unknown = undefined;
    try {
      body = await resp.json();
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(resp.status, `${resp.status} ${resp.statusText}`, body);
  }
  return (await resp.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body: unknown) =>
    request<T>(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  delete: <T>(path: string) => request<T>(path, { method: "DELETE" }),
  put: <T>(path: string, body: unknown) =>
    request<T>(path, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
};
