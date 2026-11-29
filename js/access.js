// Account role / status for the signed-in user.
//
// IMPORTANT: this is for UI decisions only (which menu items to show, where to
// redirect). It is read fresh from the database on every page load and never
// stored in localStorage/sessionStorage. Real authorization happens in the
// database: RLS policies and the admin_* SECURITY DEFINER functions check the
// role server-side, so editing this value in the browser grants nothing.
import { supabase } from "./supabase.js";

let cached = null;

export async function fetchAccess(userId) {
  if (cached && cached.id === userId) return cached;
  const { data, error } = await supabase
    .from("profiles")
    .select("id, role, account_status, simulation_consent, simulation_consent_at")
    .eq("id", userId)
    .single();
  if (error) throw error;
  cached = Object.freeze({ ...data, isAdmin: data.role === "admin" && data.account_status === "active" });
  return cached;
}

export function clearAccessCache() {
  cached = null;
}
