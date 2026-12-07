// Unit tests for the Security Lab gateway (supabase/functions/security-lab-gateway/gateway.js).
// Run: node --test tests/gateway/
import test from "node:test";
import assert from "node:assert/strict";
import { handleGatewayRequest, hmacHex } from "../../supabase/functions/security-lab-gateway/gateway.js";

const SECRET = "s".repeat(40);
const NOW = 1_800_000_000_000;
let n = 0;
const nonce = () => (++n).toString(16).padStart(32, "0");

function fakeDeps(overrides = {}) {
  const seen = new Set();
  const calls = [];
  return {
    calls,
    secret: SECRET,
    now: () => NOW,
    getUser: async (token) => (token === "valid-admin-token-xxxxxxxx" ? { id: "11111111-1111-1111-1111-111111111111" }
      : token === "valid-user-token-xxxxxxxxx" ? { id: "22222222-2222-2222-2222-222222222222" } : null),
    rpc: async (fn, args) => {
      calls.push([fn, args]);
      if (fn === "lab_gateway_claim_nonce") { const fresh = !seen.has(args.p_nonce); seen.add(args.p_nonce); return { data: fresh }; }
      if (fn === "lab_get_admin") return { data: args.p_user.startsWith("1111") ? { is_admin: true, id: args.p_user, email: "a@x.test" } : { is_admin: false } };
      if (fn === "lab_check_target") return { data: { eligible: true, reason: null } };
      if (fn === "lab_list_targets") return { data: { total: 0, users: [] } };
      if (fn === "lab_ingest_security_event") return { data: { accepted: true, duplicate: false, id: "e1" } };
      if (fn === "lab_update_event_status") return { data: { updated: true } };
      if (fn === "lab_get_event_status") return { data: [] };
      if (fn === "lab_record_attempt") return { data: null };
      if (fn === "lab_record_attacker") return { data: { recorded: true, attacker_verified: true } };
      return { error: { message: "unexpected" } };
    },
    ...overrides,
  };
}

async function signed(body, { secret = SECRET, ts = Math.floor(NOW / 1000), nc = nonce(), tamper } = {}) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const sig = await hmacHex(secret, `${ts}.${nc}.${text}`);
  const headers = { "x-lab-timestamp": String(ts), "x-lab-nonce": nc, "x-lab-signature": sig };
  return { method: "POST", header: (h) => headers[h.toLowerCase()] ?? null, bodyText: tamper ? tamper(text) : text };
}

test("known HMAC vector (shared with the Python client tests)", async () => {
  assert.equal(await hmacHex("k".repeat(32), "1800000000.0123456789abcdef0123456789abcdef.{}"),
    "16f7e7995bd7c93838a7252517d443cf7d76e48d07d66c900913b66dae6e0973");
});

test("valid signed request reaches the action", async () => {
  const deps = fakeDeps();
  const res = await handleGatewayRequest(await signed({ action: "list_targets", params: { search: "bob" } }), deps);
  assert.equal(res.status, 200);
  assert.deepEqual(deps.calls.at(-1), ["lab_list_targets", { p_search: "bob", p_eligible_only: false, p_limit: 25, p_offset: 0 }]);
});

test("wrong secret, tampered body and missing headers are rejected before any database call", async () => {
  for (const req of [
    await signed({ action: "list_targets" }, { secret: "x".repeat(40) }),
    await signed({ action: "list_targets" }, { tamper: (t) => t.replace("list_targets", "check_target") }),
    { method: "POST", header: () => null, bodyText: "{}" },
  ]) {
    const deps = fakeDeps();
    const res = await handleGatewayRequest(req, deps);
    assert.equal(res.status, 401);
    // The only database call is the attempt log entry; nothing the request asked for runs.
    assert.deepEqual(deps.calls.map(([fn]) => fn), ["lab_record_attempt"]);
    assert.match(deps.calls[0][1].p_action, /^gateway\.(unsigned_request|forged_signature)$/);
  }
});

test("rejected requests are logged with the caller's IP and browser", async () => {
  const deps = fakeDeps();
  const req = await signed({ action: "list_targets" }, { secret: "x".repeat(40) });
  const headers = { "x-forwarded-for": "198.51.100.7, 10.0.0.1", "user-agent": "curl/8.4" };
  const withMeta = { ...req, header: (h) => headers[h.toLowerCase()] ?? req.header(h) };
  await handleGatewayRequest(withMeta, deps);
  const [, args] = deps.calls.find(([fn]) => fn === "lab_record_attempt");
  assert.deepEqual([args.p_action, args.p_ip, args.p_user_agent], ["gateway.forged_signature", "198.51.100.7", "curl/8.4"]);
});

test("a failing attempt log never changes the gateway's answer", async () => {
  const deps = fakeDeps({ rpc: async () => { throw new Error("database down"); } });
  const res = await handleGatewayRequest({ method: "POST", header: () => null, bodyText: "{}" }, deps);
  assert.equal(res.status, 401);
});

test("stale timestamps are rejected", async () => {
  const res = await handleGatewayRequest(await signed({ action: "list_targets" }, { ts: Math.floor(NOW / 1000) - 301 }), fakeDeps());
  assert.equal(res.body.error.code, "stale_request");
});

test("a replayed request is refused", async () => {
  const deps = fakeDeps();
  const req = await signed({ action: "list_targets" });
  assert.equal((await handleGatewayRequest(req, deps)).status, 200);
  assert.equal((await handleGatewayRequest(req, deps)).status, 409);
});

test("gateway refuses to run without a strong secret", async () => {
  const res = await handleGatewayRequest(await signed({ action: "list_targets" }), fakeDeps({ secret: "short" }));
  assert.equal(res.status, 503);
});

test("non-POST, oversized and unknown actions", async () => {
  assert.equal((await handleGatewayRequest({ method: "GET", header: () => null, bodyText: "" }, fakeDeps())).status, 405);
  assert.equal((await handleGatewayRequest(await signed({ action: "x".repeat(17_000) }), fakeDeps())).status, 413);
  assert.equal((await handleGatewayRequest(await signed({ action: "drop_tables" }), fakeDeps())).body.error.code, "unknown_action");
  assert.equal((await handleGatewayRequest(await signed({ action: "constructor" }), fakeDeps())).body.error.code, "unknown_action");
});

test("verify_admin: admin accepted, user refused, bad token refused", async () => {
  const ok = await handleGatewayRequest(await signed({ action: "verify_admin", params: { access_token: "valid-admin-token-xxxxxxxx" } }), fakeDeps());
  assert.equal(ok.status, 200);
  assert.equal(ok.body.data.is_admin, true);
  const userDeps = fakeDeps();
  const user = await handleGatewayRequest(await signed({ action: "verify_admin", params: { access_token: "valid-user-token-xxxxxxxxx" } }), userDeps);
  assert.equal(user.status, 403);
  const logged = userDeps.calls.find(([fn]) => fn === "lab_record_attempt")[1];
  assert.deepEqual([logged.p_action, logged.p_user], ["lab.signin_not_admin", "22222222-2222-2222-2222-222222222222"],
    "non-admin sign-in attempt logged with the Papay user ID");
  const badDeps = fakeDeps();
  const bad = await handleGatewayRequest(await signed({ action: "verify_admin", params: { access_token: "forged-token-xxxxxxxxxxxx" } }), badDeps);
  assert.equal(bad.status, 401);
  assert.equal(badDeps.calls.find(([fn]) => fn === "lab_record_attempt")[1].p_action, "lab.signin_invalid_session");
});

test("check_target accepts exactly one UUID", async () => {
  for (const user_id of [["22222222-2222-2222-2222-222222222222"], "not-a-uuid", "22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333", null]) {
    const res = await handleGatewayRequest(await signed({ action: "check_target", params: { user_id } }), fakeDeps());
    assert.equal(res.status, 400, `rejects ${JSON.stringify(user_id)}`);
  }
  const res = await handleGatewayRequest(await signed({ action: "check_target", params: { user_id: "22222222-2222-2222-2222-222222222222" } }), fakeDeps());
  assert.equal(res.status, 200);
});

test("unknown params are rejected", async () => {
  const res = await handleGatewayRequest(await signed({ action: "list_targets", params: { search: "a", role: "admin" } }), fakeDeps());
  assert.equal(res.status, 400);
});

test("database errors are not leaked", async () => {
  const deps = fakeDeps();
  const rpc = deps.rpc;
  deps.rpc = async (fn, args) => (fn === "lab_list_targets" ? { error: { message: "relation secret_table does not exist" } } : rpc(fn, args));
  const res = await handleGatewayRequest(await signed({ action: "list_targets" }), deps);
  assert.equal(res.status, 502);
  assert.ok(!JSON.stringify(res.body).includes("secret_table"));
});

// ------------------------------------------------------------------ event delivery
const BOB = "22222222-2222-2222-2222-222222222222";
const event = (over = {}) => ({
  incident_id: "SIM-2026-001", user_id: BOB, simulation_type: "ransomware", title: "Ransomware Simulation",
  message: "Detected during a controlled simulation.", severity: "high", status: "running",
  details: { what_happened: "x", why_alert: "y", red_flags: ["a"], recommended_actions: ["b"] },
  affected_items: [{ position: 1, name: "A.xlsx", kind: "spreadsheet" }], ransom_amount: 50000, ...over,
});

test("deliver_event passes a validated event to the database", async () => {
  const deps = fakeDeps();
  const res = await handleGatewayRequest(await signed({ action: "deliver_event", params: event() }), deps);
  assert.equal(res.status, 200);
  const [fn, args] = deps.calls.at(-1);
  assert.equal(fn, "lab_ingest_security_event");
  assert.equal(args.p_event.incident_id, "SIM-2026-001");
});

test("deliver_event rejects malformed events before the database", async () => {
  const bad = [
    { incident_id: "SIM-1" }, { user_id: [BOB] }, { user_id: `${BOB},${BOB}` }, { simulation_type: "real_ransomware" },
    { severity: "extreme" }, { status: "deleted" }, { title: "x".repeat(121) }, { ransom_amount: 5_000_000 },
    { ransom_amount: 12.5 }, { simulation_type: "phishing", ransom_amount: 1000, affected_items: [] },
    { affected_items: Array.from({ length: 11 }, (_, i) => ({ position: 1, name: `f${i}`, kind: "x" })) },
    { affected_items: [{ position: 1, name: "a", kind: "x", path: "C:/Users" }] },
    { details: { what_happened: "x", script: "alert(1)" } }, { extra: true },
  ];
  for (const over of bad) {
    const deps = fakeDeps();
    const res = await handleGatewayRequest(await signed({ action: "deliver_event", params: event(over) }), deps);
    assert.equal(res.status, 400, JSON.stringify(over));
    assert.ok(!deps.calls.some(([fn]) => fn === "lab_ingest_security_event"), "no ingest for bad payloads");
  }
});

test("update_event_status and get_event_status validate input", async () => {
  const ok1 = await handleGatewayRequest(await signed({ action: "update_event_status", params: { incident_id: "SIM-2026-001", user_id: BOB, status: "resolved" } }), fakeDeps());
  assert.equal(ok1.status, 200);
  const bad1 = await handleGatewayRequest(await signed({ action: "update_event_status", params: { incident_id: "SIM-2026-001", user_id: BOB, status: "paid" } }), fakeDeps());
  assert.equal(bad1.status, 400);
  const ok2 = await handleGatewayRequest(await signed({ action: "get_event_status", params: { incident_ids: ["SIM-2026-001"] } }), fakeDeps());
  assert.equal(ok2.status, 200);
  const tooMany = Array.from({ length: 51 }, (_, i) => `SIM-2026-${String(i + 1).padStart(3, "0")}`);
  const bad2 = await handleGatewayRequest(await signed({ action: "get_event_status", params: { incident_ids: tooMany } }), fakeDeps());
  assert.equal(bad2.status, 400);
});

// ------------------------------------------------------------------ attack log
test("deliver_event records the launching admin and fictional indicators separately", async () => {
  const deps = fakeDeps();
  const attacker = { alias: "ATK-7F3A", ip: "203.0.113.42", device: "Windows 10 · Chrome", location: "Kota fiktif" };
  const res = await handleGatewayRequest(await signed({ action: "deliver_event",
    params: event({ launched_by: "11111111-1111-1111-1111-111111111111", attacker }) }), deps);
  assert.equal(res.status, 200);
  const ingest = deps.calls.find(([fn]) => fn === "lab_ingest_security_event")[1];
  assert.ok(!("launched_by" in ingest.p_event) && !("attacker" in ingest.p_event), "identity is not part of the victim's event");
  const rec = deps.calls.find(([fn]) => fn === "lab_record_attacker")[1];
  assert.deepEqual([rec.p_incident_id, rec.p_user_id, rec.p_admin, rec.p_indicators],
    ["SIM-2026-001", BOB, "11111111-1111-1111-1111-111111111111", attacker]);
});

test("attacker fields are validated", async () => {
  for (const over of [{ launched_by: "admin" }, { launched_by: ["11111111-1111-1111-1111-111111111111"] },
    { attacker: { alias: "x".repeat(25) } }, { attacker: { email: "someone@example.com" } }, { attacker: "ATK" }]) {
    const deps = fakeDeps();
    const res = await handleGatewayRequest(await signed({ action: "deliver_event", params: event(over) }), deps);
    assert.equal(res.status, 400, JSON.stringify(over));
    assert.ok(!deps.calls.some(([fn]) => fn === "lab_record_attacker"));
  }
});

test("no attacker is recorded when Papay refuses the event", async () => {
  const deps = fakeDeps();
  const rpc = deps.rpc;
  deps.rpc = async (fn, args) => (fn === "lab_ingest_security_event" ? { data: { accepted: false, reason: "target_ineligible" } } : rpc(fn, args));
  await handleGatewayRequest(await signed({ action: "deliver_event", params: event({ launched_by: "11111111-1111-1111-1111-111111111111" }) }), deps);
  assert.ok(!deps.calls.some(([fn]) => fn === "lab_record_attacker"));
});
