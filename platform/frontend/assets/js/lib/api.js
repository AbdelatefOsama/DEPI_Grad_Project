// JSON client for the platform API. Every state-changing call carries the
// X-NileTech-Request header the server requires (CSRF protection); the session
// lives in an HttpOnly cookie the page can't read.

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.message || `Request failed (${status})`);
    this.status = status;
    this.code = body?.error || "error";
    this.field = body?.field || null;
    this.stage = body?.stage || null;
  }
}

const listeners = new Set();
/** Called with the ApiError whenever the server says the session is gone (401). */
export function onSessionEnd(fn) { listeners.add(fn); return () => listeners.delete(fn); }

async function request(method, path, body) {
  const init = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
  if (method !== "GET") {
    init.headers["X-NileTech-Request"] = "1";
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body ?? {});
  }
  let response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError(0, { error: "network", message: "The platform can't be reached. Check your VPN connection and try again." });
  }
  const type = response.headers.get("Content-Type") || "";
  const data = type.includes("application/json") ? await response.json().catch(() => null) : await response.text();
  if (!response.ok) {
    const error = new ApiError(response.status, typeof data === "object" ? data : null);
    if (response.status === 401 && !path.startsWith("/api/auth/")) listeners.forEach((fn) => fn(error));
    throw error;
  }
  return data;
}

export const api = {
  get: (path) => request("GET", path),
  post: (path, body) => request("POST", path, body),
  put: (path, body) => request("PUT", path, body),
  patch: (path, body) => request("PATCH", path, body),
  del: (path, body) => request("DELETE", path, body),
};

/** Query string from an object, skipping empty values. */
export function qs(params) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== "") search.set(k, v); });
  const text = search.toString();
  return text ? `?${text}` : "";
}
