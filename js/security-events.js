// Security events from Papay Security Lab simulations: queries, actions and
// shared rendering helpers used by the homepage pop-up and the Security Center.
//
// Reads go through RLS (a user only ever receives their own rows). Every write
// goes through a SECURITY DEFINER RPC that re-checks ownership server-side.
import { supabase } from "./supabase.js";
import { escapeHtml, formatDateTime, formatIDR, icon, newIdempotencyKey } from "./ui.js";

const COLUMNS = "id, incident_id, user_id, simulation_type, title, message, severity, status, is_simulation, is_read, "
  + "displayed_at, acknowledged_at, details, timeline, affected_items, ransom_amount, payment_status, paid_at, created_at, "
  + "attacker_indicators"; // fictional only; the real attacker is never readable by users

export const TYPE_LABEL = {
  suspicious_login: "Login mencurigakan",
  phishing: "Percobaan phishing",
  unusual_transaction: "Pola transaksi tidak biasa",
  ransomware: "Ransomware",
};
export const SEVERITY = {
  low: ["Rendah", "low"], medium: ["Sedang", "medium"], high: ["Tinggi", "high"], critical: ["Kritis", "critical"],
};
export const STATUS = {
  running: "Berjalan", detected: "Terdeteksi", contained: "Diisolasi", resolved: "Selesai", stopped: "Dihentikan",
};
const ITEM = { encrypted_simulated: ["Terenkripsi (simulasi)", "locked"], recovered: ["Recovered", "ok"], unaffected: ["Tidak terdampak", "ok"] };

export const simBadge = () => `<span class="sim-badge">${icon("shield-alert", 14)}SIMULASI</span>`;
export const severityBadge = (s) => { const [l, t] = SEVERITY[s] || [s, "medium"]; return `<span class="sev sev--${t}">${escapeHtml(l)}</span>`; };
export const statusLabel = (s) => STATUS[s] || s;

/** The ransom can still be paid: ransomware, unpaid, and the incident is not finished. */
export const canPayRansom = (e) => e.simulation_type === "ransomware" && e.payment_status === "unpaid"
  && !["resolved", "stopped"].includes(e.status);

/** A ransomware incident locks Papay while it is active, unpaid and not yet answered. */
export const isLocking = (e) => Boolean(e) && e.simulation_type === "ransomware" && e.payment_status === "unpaid"
  && !e.acknowledged_at && ["running", "detected", "contained"].includes(e.status);

/** The oldest ransomware incident that currently locks the app, or null. */
export async function fetchLockingEvent() {
  const { data, error } = await supabase.from("security_events").select(COLUMNS)
    .eq("simulation_type", "ransomware").eq("payment_status", "unpaid").is("acknowledged_at", null)
    .in("status", ["running", "detected", "contained"])
    .order("created_at", { ascending: true }).limit(1);
  if (error) throw error;
  return data[0] || null;
}

export async function fetchSecurityEvents({ pendingOnly = false, limit = 50 } = {}) {
  let q = supabase.from("security_events").select(COLUMNS).order("created_at", { ascending: !pendingOnly ? false : true }).limit(limit);
  if (pendingOnly) q = q.is("displayed_at", null).is("acknowledged_at", null);
  const { data, error } = await q;
  if (error) throw error;
  return data;
}

export async function fetchSecurityEvent(incidentId) {
  const { data, error } = await supabase.from("security_events").select(COLUMNS).eq("incident_id", incidentId).maybeSingle();
  if (error) throw error;
  return data;
}

export async function unacknowledgedCount() {
  const { count, error } = await supabase.from("security_events").select("id", { count: "exact", head: true }).is("acknowledged_at", null);
  return error ? 0 : count || 0;
}

/** Call an RPC. A denial the server logged comes back as {error: {...}} (it is
 *  returned, not raised, so the attempt log survives); treat it as an error. */
export async function rpcOrThrow(name, args) {
  const { data, error } = await supabase.rpc(name, args);
  if (error) throw error;
  if (data && typeof data === "object" && data.error) throw new Error(data.error.message || "Akses ditolak.");
  return data;
}

export const markDisplayed = (id) => rpcOrThrow("mark_security_event_displayed", { p_event_id: id });

export const acknowledge = (id) => rpcOrThrow("acknowledge_security_event", { p_event_id: id });

/** Pay the simulated ransom with the virtual Papay balance. One key per click is fine:
 *  the server returns the original payment for any repeat on the same incident. */
export const payRansom = (incidentId) =>
  rpcOrThrow("pay_simulation_ransom", { p_incident_id: incidentId, p_idempotency_key: newIdempotencyKey() });

export function affectedItemsList(items) {
  if (!items?.length) return "";
  return `<ul class="doc-list">${items.map((i) => {
    const [label, tone] = ITEM[i.status] || [i.status, "ok"];
    return `<li><span class="doc-icon doc-icon--${tone}">${icon(tone === "locked" ? "file-lock" : "file-text", 18)}</span>
      <span class="doc-name">${escapeHtml(i.name)}</span><span class="doc-state doc-state--${tone}">${escapeHtml(label)}</span></li>`;
  }).join("")}</ul>`;
}

export function factRows(e) {
  return [
    ["ID insiden", `<span class="mono">${escapeHtml(e.incident_id)}</span>`],
    ["Jenis", escapeHtml(TYPE_LABEL[e.simulation_type] || e.simulation_type)],
    ["Tingkat", severityBadge(e.severity)],
    ["Status", escapeHtml(statusLabel(e.status))],
    ["Waktu", escapeHtml(formatDateTime(e.created_at))],
  ];
}

export const ransomLine = (e) => (e.ransom_amount ? formatIDR(e.ransom_amount) : "");
