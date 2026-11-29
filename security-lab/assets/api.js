// Security Lab frontend: configuration, admin sign-in and the lab API client.
//
// Sign-in: the admin enters their Papay credentials; supabase-js (public anon
// key) returns a Papay access token, which is sent once to the lab API. The
// lab API asks Papay (signed gateway) whether that user is an active admin and
// only then issues a lab session token. The Papay session is signed out right
// after, so this page keeps only the short-lived lab token (per tab).
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.45.4/+esm";

let env = null;
try { env = (await import("../config.js")).default; } catch { env = null; }

function loopbackOrigin(value, fallback) {
  try {
    const u = new URL(value || fallback);
    return ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname) && u.protocol === "http:" ? u.origin : fallback;
  } catch { return fallback; }
}
function safeHttpUrl(value, fallback) {
  try { const u = new URL(value || fallback); return ["http:", "https:"].includes(u.protocol) ? u.origin : fallback; } catch { return fallback; }
}

export const config = {
  ready: Boolean(env?.SUPABASE_URL && env?.SUPABASE_ANON_KEY && !String(env.SUPABASE_URL).includes("your-project-ref")),
  apiUrl: loopbackOrigin(env?.LAB_API_URL, "http://127.0.0.1:5800"),
  papayUrl: safeHttpUrl(env?.PAPAY_URL, "http://localhost:5500"),
};

const supabase = config.ready
  ? createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, { auth: { persistSession: false, autoRefreshToken: false } })
  : null;

const TOKEN_KEY = "papay-lab-session";
const readToken = () => { try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; } };
const writeToken = (t) => { try { t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY); } catch { /* private mode */ } };

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details || {};
  }
}

let onUnauthorized = () => {};
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn; };

async function request(path, { method = "GET", body, raw = false } = {}) {
  const headers = {};
  const token = readToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(`${config.apiUrl}/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "offline", `Lab API is not reachable at ${config.apiUrl}. Start it with: python run_lab.py`);
  }
  if (res.status === 401 && path !== "/session") {
    writeToken(null);
    onUnauthorized();
  }
  if (!res.ok) {
    let err = {};
    try { err = (await res.json()).error || {}; } catch { /* not json */ }
    throw new ApiError(res.status, err.code || "error", err.message || `Request failed (${res.status}).`, err.details);
  }
  return raw ? res : res.json();
}

export const lab = {
  hasSession: () => Boolean(readToken()),

  async signIn(email, password) {
    if (!supabase) throw new ApiError(0, "not_configured", "Security Lab is not configured. Create security-lab/config.js.");
    const { data, error } = await supabase.auth.signInWithPassword({ email, password });
    if (error) throw new ApiError(401, "papay_sign_in", /invalid login/i.test(error.message) ? "Wrong email or password." : error.message);
    try {
      const session = await request("/session", { method: "POST", body: { access_token: data.session.access_token } });
      writeToken(session.token);
      return session.admin;
    } finally {
      // The lab keeps only its own session; drop the Papay one from this page.
      await supabase.auth.signOut({ scope: "local" }).catch(() => {});
    }
  },

  async signOut() {
    try { await request("/session", { method: "DELETE" }); } catch { /* already gone */ }
    writeToken(null);
  },

  me: () => request("/me"),
  stats: () => request("/stats"),
  types: () => request("/simulation-types"),
  targets: ({ search = "", eligible = false, offset = 0, limit = 10 } = {}) => {
    const q = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (search) q.set("search", search);
    if (eligible) q.set("eligible", "1");
    return request(`/targets?${q}`);
  },
  simulations: ({ status = "", search = "", limit = 50, offset = 0 } = {}) => {
    const q = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (status) q.set("status", status);
    if (search) q.set("search", search);
    return request(`/simulations?${q}`);
  },
  simulation: (id) => request(`/simulations/${encodeURIComponent(id)}`),
  create: (body) => request("/simulations", { method: "POST", body }),
  transition: (id, to) => request(`/simulations/${encodeURIComponent(id)}/transition`, { method: "POST", body: { to } }),
  retryDelivery: (id) => request(`/simulations/${encodeURIComponent(id)}/deliveries/retry`, { method: "POST", body: {} }),
  deliveries: (status = "") => request(`/deliveries${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  incidents: () => request("/incidents"),
  activity: (before) => request(`/activity?limit=40${before ? `&before=${before}` : ""}`),
  async download(kind) {
    const res = await request(`/reports/simulations.${kind}`, { raw: true });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement("a"), { href: url, download: `papay-security-lab-report.${kind}` });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
