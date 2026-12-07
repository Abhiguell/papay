// Papay <-> Security Lab gateway: request authentication and actions.
//
// Pure ES module (Web Crypto only, no Deno/Node APIs) so the exact same code
// runs in the Supabase Edge Function and in the Node test harness.
//
// Protocol (Security Lab backend -> this gateway), all over HTTPS:
//   POST, Content-Type: application/json, body {"action": "...", "params": {...}}
//   X-Lab-Timestamp: unix seconds
//   X-Lab-Nonce:     32 lowercase hex chars, never reused
//   X-Lab-Signature: hex HMAC-SHA256(secret, `${timestamp}.${nonce}.${body}`)
//
// The browser can never call this successfully: it does not have the shared
// secret, and the function sends no CORS headers.

export const MAX_BODY_BYTES = 16 * 1024;
export const MAX_SKEW_SECONDS = 300;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NONCE_RE = /^[a-f0-9]{32}$/;
const SIG_RE = /^[a-f0-9]{64}$/;

const enc = new TextEncoder();

export async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  return Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const fail = (status, code, message) => ({ status, body: { error: { code, message } } });

// Record a suspicious request in Papay's attempt log (best effort: never
// changes the response). Repeats from the same IP within an hour are counted,
// not stored again, so forged-request floods cannot fill the table.
async function note(deps, req, action, user = null, details = {}) {
  try {
    await deps.rpc("lab_record_attempt", {
      p_action: action,
      p_ip: (req.header("cf-connecting-ip") || (req.header("x-forwarded-for") || "").split(",")[0] || "").trim().slice(0, 64) || null,
      p_user_agent: (req.header("user-agent") || "").slice(0, 200) || null,
      p_user: user,
      p_details: details,
    });
  } catch { /* logging must never break the gateway */ }
}
const ok = (data) => ({ status: 200, body: { data } });

function int(value, fallback, low, high) {
  if (value === undefined || value === null) return fallback;
  if (!Number.isInteger(value)) throw new TypeError("must be an integer");
  return Math.min(high, Math.max(low, value));
}

function onlyKeys(obj, allowed) {
  const extra = Object.keys(obj).filter((k) => !allowed.includes(k));
  if (extra.length) throw new TypeError(`unknown params: ${extra.join(", ")}`);
}

async function call(deps, fn, args) {
  const { data, error } = await deps.rpc(fn, args);
  if (error) throw Object.assign(new Error(error.message || "database error"), { gateway: true });
  return data;
}

// --------------------------------------------------------------- actions
const ACTIONS = {
  // Sign-in: exchange a Papay access token for the admin's identity.
  async verify_admin(params, deps) {
    onlyKeys(params, ["access_token"]);
    const token = params.access_token;
    if (typeof token !== "string" || token.length < 20 || token.length > 4096) throw new TypeError("access_token required");
    const user = await deps.getUser(token);
    if (!user?.id) {
      await note(deps, deps._req, "lab.signin_invalid_session");
      return fail(401, "invalid_session", "Papay session is not valid.");
    }
    const admin = await call(deps, "lab_get_admin", { p_user: user.id });
    if (!admin?.is_admin) {
      await note(deps, deps._req, "lab.signin_not_admin", user.id);
      return fail(403, "not_admin", "Only active Papay admins can use the Security Lab.");
    }
    return ok(admin);
  },

  async list_targets(params, deps) {
    onlyKeys(params, ["search", "eligible_only", "limit", "offset"]);
    if (params.search !== undefined && params.search !== null && (typeof params.search !== "string" || params.search.length > 100)) {
      throw new TypeError("search must be text up to 100 characters");
    }
    if (params.eligible_only !== undefined && typeof params.eligible_only !== "boolean") throw new TypeError("eligible_only must be boolean");
    return ok(await call(deps, "lab_list_targets", {
      p_search: params.search || null,
      p_eligible_only: Boolean(params.eligible_only),
      p_limit: int(params.limit, 25, 1, 100),
      p_offset: int(params.offset, 0, 0, 1_000_000),
    }));
  },

  // Authoritative per-user check. Exactly one user id, validated server-side.
  async check_target(params, deps) {
    onlyKeys(params, ["user_id", "admin_id"]);
    if (typeof params.user_id !== "string" || !UUID_RE.test(params.user_id)) throw new TypeError("user_id must be one UUID");
    if (params.admin_id !== undefined && (typeof params.admin_id !== "string" || !UUID_RE.test(params.admin_id))) throw new TypeError("admin_id must be a UUID");
    return ok(await call(deps, "lab_check_target", { p_user: params.user_id, p_admin: params.admin_id || null }));
  },

  // Deliver one simulation event to its single target user. Idempotent per
  // incident_id; Papay re-checks eligibility and refuses reassignment.
  async deliver_event(params, deps) {
    onlyKeys(params, ["incident_id", "user_id", "simulation_type", "title", "message", "severity", "status",
                      "details", "affected_items", "ransom_amount", "launched_by", "attacker"]);
    incident(params.incident_id);
    uuid(params.user_id, "user_id");
    // Who launched it (admins only ever see this) and fictional indicators (the victim sees these).
    if (params.launched_by !== undefined) uuid(params.launched_by, "launched_by");
    const attacker = params.attacker ?? {};
    if (typeof attacker !== "object" || Array.isArray(attacker)) throw new TypeError("attacker must be an object");
    onlyKeys(attacker, ["alias", "ip", "device", "location"]);
    for (const [k, max] of [["alias", 24], ["ip", 45], ["device", 60], ["location", 60]]) {
      if (attacker[k] !== undefined) text(attacker[k], 1, max, k);
    }
    oneOf(params.simulation_type, TYPES, "simulation_type");
    text(params.title, 3, 120, "title");
    text(params.message, 3, 500, "message");
    oneOf(params.severity, ["low", "medium", "high", "critical"], "severity");
    oneOf(params.status, STATUSES, "status");
    const d = params.details ?? {};
    if (typeof d !== "object" || Array.isArray(d)) throw new TypeError("details must be an object");
    onlyKeys(d, ["what_happened", "why_alert", "red_flags", "recommended_actions"]);
    for (const k of ["what_happened", "why_alert"]) if (d[k] !== undefined) text(d[k], 0, 600, k);
    for (const k of ["red_flags", "recommended_actions"]) {
      if (d[k] === undefined) continue;
      if (!Array.isArray(d[k]) || d[k].length > 8) throw new TypeError(`${k} must be a list of up to 8 items`);
      d[k].forEach((v) => text(v, 1, 200, k));
    }
    const items = params.affected_items ?? [];
    if (!Array.isArray(items) || items.length > 10) throw new TypeError("affected_items must be a list of up to 10");
    items.forEach((i) => {
      if (!i || typeof i !== "object") throw new TypeError("affected item must be an object");
      onlyKeys(i, ["position", "name", "kind"]);
      if (!Number.isInteger(i.position) || i.position < 1 || i.position > 10) throw new TypeError("position must be 1-10");
      text(i.name, 1, 80, "name");
      text(i.kind, 1, 20, "kind");
    });
    if (params.simulation_type === "ransomware") {
      if (!Number.isInteger(params.ransom_amount) || params.ransom_amount < 1000 || params.ransom_amount > 1_000_000) {
        throw new TypeError("ransom_amount must be a whole number between 1000 and 1000000");
      }
    } else if (params.ransom_amount !== undefined && params.ransom_amount !== null) {
      throw new TypeError("only ransomware events have a ransom");
    }
    const { launched_by: launchedBy, attacker: _attacker, ...event } = params;
    const result = await call(deps, "lab_ingest_security_event", { p_event: { ...event, details: d, affected_items: items } });
    if (result?.accepted && (launchedBy || Object.keys(attacker).length)) {
      // Separate step so the incident itself never depends on it; Papay only
      // stores the attacker if launched_by is an active admin.
      await call(deps, "lab_record_attacker", {
        p_incident_id: params.incident_id, p_user_id: params.user_id, p_admin: launchedBy ?? null, p_indicators: attacker,
      });
    }
    return ok(result);
  },

  async update_event_status(params, deps) {
    onlyKeys(params, ["incident_id", "user_id", "status"]);
    incident(params.incident_id);
    uuid(params.user_id, "user_id");
    oneOf(params.status, STATUSES, "status");
    return ok(await call(deps, "lab_update_event_status", { p_incident_id: params.incident_id, p_user_id: params.user_id, p_status: params.status }));
  },

  async get_event_status(params, deps) {
    onlyKeys(params, ["incident_ids"]);
    if (!Array.isArray(params.incident_ids) || params.incident_ids.length < 1 || params.incident_ids.length > 50) {
      throw new TypeError("incident_ids must be a list of 1-50 IDs");
    }
    params.incident_ids.forEach(incident);
    return ok(await call(deps, "lab_get_event_status", { p_incident_ids: params.incident_ids }));
  },
};

const TYPES = ["suspicious_login", "phishing", "unusual_transaction", "ransomware"];
const STATUSES = ["running", "detected", "contained", "resolved", "stopped"];
function incident(v) { if (typeof v !== "string" || !/^SIM-\d{4}-\d{3,6}$/.test(v)) throw new TypeError("incident_id is invalid"); }
function uuid(v, name) { if (typeof v !== "string" || !UUID_RE.test(v)) throw new TypeError(`${name} must be one UUID`); }
function oneOf(v, list, name) { if (!list.includes(v)) throw new TypeError(`${name} is invalid`); }
function text(v, min, max, name) { if (typeof v !== "string" || v.length < min || v.length > max) throw new TypeError(`${name} must be text of ${min}-${max} characters`); }

export const ACTION_NAMES = Object.keys(ACTIONS);

/**
 * @param {{method: string, header: (name: string) => string|null, bodyText: string}} req
 * @param {{secret: string, now: () => number, rpc: Function, getUser: Function, actions?: object}} deps
 */
export async function handleGatewayRequest(req, deps) {
  try {
    if (req.method !== "POST") return fail(405, "method_not_allowed", "POST only.");
    if (!deps.secret || deps.secret.length < 32) return fail(503, "not_configured", "Gateway secret is not configured.");
    if (enc.encode(req.bodyText || "").length > MAX_BODY_BYTES) return fail(413, "too_large", "Request body too large.");

    const ts = req.header("x-lab-timestamp") || "";
    const nonce = req.header("x-lab-nonce") || "";
    const signature = (req.header("x-lab-signature") || "").toLowerCase();
    if (!/^\d{9,11}$/.test(ts) || !NONCE_RE.test(nonce) || !SIG_RE.test(signature)) {
      await note(deps, req, "gateway.unsigned_request");
      return fail(401, "bad_signature", "Missing or malformed signature headers.");
    }
    if (Math.abs(deps.now() / 1000 - Number(ts)) > MAX_SKEW_SECONDS) {
      await note(deps, req, "gateway.stale_request");
      return fail(401, "stale_request", "Request timestamp is outside the allowed window.");
    }
    const expected = await hmacHex(deps.secret, `${ts}.${nonce}.${req.bodyText}`);
    if (!timingSafeEqualHex(expected, signature)) {
      await note(deps, req, "gateway.forged_signature");
      return fail(401, "bad_signature", "Signature does not match.");
    }
    // Only after the signature is valid, so unauthenticated callers cannot fill the nonce table.
    if (!(await call(deps, "lab_gateway_claim_nonce", { p_nonce: nonce }))) {
      await note(deps, req, "gateway.replayed_request");
      return fail(409, "replayed_request", "This request was already processed.");
    }

    let payload;
    try { payload = JSON.parse(req.bodyText); } catch { return fail(400, "invalid_json", "Body must be JSON."); }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return fail(400, "invalid_json", "Body must be a JSON object.");
    const actions = deps.actions || ACTIONS;
    const handler = Object.hasOwn(actions, payload.action) ? actions[payload.action] : null;
    if (!handler) return fail(400, "unknown_action", "Unknown action.");
    const params = payload.params ?? {};
    if (typeof params !== "object" || Array.isArray(params)) return fail(400, "invalid_params", "params must be an object.");
    return await handler(params, { ...deps, _req: req });
  } catch (err) {
    if (err instanceof TypeError) return fail(400, "invalid_params", err.message);
    // Never leak database details to the caller.
    return fail(502, "upstream_error", "The gateway could not complete the request.");
  }
}
