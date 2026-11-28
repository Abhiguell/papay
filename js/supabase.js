// Supabase client (browser). Uses ONLY the public anon/publishable key.
// Every table is protected by RLS; money moves only through RPC functions.
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.45.4/+esm";

let env = null;
try {
  env = (await import("./env.js")).default;
} catch {
  env = null;
}

export const isConfigured = Boolean(
  env && env.SUPABASE_URL && env.SUPABASE_ANON_KEY && !env.SUPABASE_URL.includes("your-project-ref")
);

export const config = {
  useEdgeFunctions: Boolean(env?.USE_EDGE_FUNCTIONS),
};

export const supabase = isConfigured
  ? createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true },
    })
  : null;

/** Turn a Supabase/PostgREST error into a user-friendly Indonesian message. */
export function friendlyError(error) {
  if (!error) return "Terjadi kesalahan. Coba lagi.";
  const msg = String(error.message || error.error_description || error);
  const map = [
    [/invalid login credentials/i, "Email atau password salah."],
    [/email not confirmed/i, "Email belum dikonfirmasi. Cek kotak masuk Anda."],
    [/user already registered/i, "Email sudah terdaftar. Silakan login."],
    [/password should be at least/i, "Password minimal 8 karakter."],
    [/rate limit|too many requests/i, "Terlalu banyak percobaan. Tunggu sebentar lalu coba lagi."],
    [/failed to fetch|networkerror|load failed/i, "Tidak dapat terhubung ke server. Periksa koneksi Anda."],
    [/jwt expired|invalid jwt|sesi tidak valid/i, "Sesi berakhir. Silakan login kembali."],
    [/same.*password|new password should be different/i, "Password baru harus berbeda dari password lama."],
  ];
  for (const [re, text] of map) if (re.test(msg)) return text;
  return msg;
}
