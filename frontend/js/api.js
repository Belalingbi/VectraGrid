/** Hardened same-origin API client (HttpOnly session cookie + CSRF header). */

async function request(path, options = {}) {
  const headers = {
    "X-CSRF-Check": "1",
    ...(options.headers || {}),
  };
  let body;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const resp = await fetch(path, {
    method: options.method || "GET",
    credentials: "same-origin",
    headers,
    body,
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const msg = data?.error?.message || `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.code = data?.error?.code || "ERROR";
    throw err;
  }
  return data;
}

export const api = {
  health: () => request("/api/v1/health"),
  me: () => request("/api/v1/auth/me"),
  register: (payload) => request("/api/v1/auth/register", { method: "POST", body: payload }),
  login: (payload) => request("/api/v1/auth/login", { method: "POST", body: payload }),
  logout: () => request("/api/v1/auth/logout", { method: "POST" }),
  mfaSetup: () => request("/api/v1/auth/mfa/setup", { method: "POST" }),
  mfaEnable: (totp_code) => request("/api/v1/auth/mfa/enable", { method: "POST", body: { totp_code } }),
  catalog: (params = {}) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) q.set(k, v);
    });
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return request(`/api/v1/catalog${suffix}`);
  },
  moduleDetail: (id) => request(`/api/v1/modules/${encodeURIComponent(id)}`),
  startSession: (moduleId) => request(`/api/v1/labs/${encodeURIComponent(moduleId)}/sessions`, { method: "POST" }),
  stopSession: (sessionId) => request(`/api/v1/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" }),
  execTerminal: (sessionId, command) =>
    request(`/api/v1/sessions/${encodeURIComponent(sessionId)}/exec`, { method: "POST", body: { command } }),
  submit: (moduleId, payload) =>
    request(`/api/v1/labs/${encodeURIComponent(moduleId)}/submissions`, { method: "POST", body: payload }),
  saveWriteup: (moduleId, content_md) =>
    request(`/api/v1/modules/${encodeURIComponent(moduleId)}/writeup`, { method: "PUT", body: { content_md } }),
  progress: () => request("/api/v1/users/me/progress"),
  exportMe: () => request("/api/v1/users/me/export"),
  deleteMe: () => request("/api/v1/users/me", { method: "DELETE" }),
  standards: (params = {}) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) q.set(k, v);
    });
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return request(`/api/v1/standards${suffix}`);
  },
  verifyCert: (code) => request(`/api/v1/certificates/verify/${encodeURIComponent(code)}`),
  createModule: (payload) => request("/api/v1/studio/modules", { method: "POST", body: payload }),
  adminOverview: () => request("/api/v1/admin/overview"),
  killSwitch: () => request("/api/v1/admin/kill-switch", { method: "POST" }),
  ingestStandards: () => request("/api/v1/admin/standards/ingest", { method: "POST" }),
};
