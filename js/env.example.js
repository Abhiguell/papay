// Copy to js/env.js (or run scripts/generate-env.sh). Public anon key only.
export default {
  SUPABASE_URL: "https://your-project-ref.supabase.co",
  SUPABASE_ANON_KEY: "your-anon-or-publishable-key",
  USE_EDGE_FUNCTIONS: false,
  // Papay Security Lab is a separate app; Papay only links to it (admins only).
  ENABLE_SECURITY_LAB: false,
  LAB_APP_URL: "http://localhost:5600",
  // Security alert pop-up (optional): Realtime is used by default; polling is the fallback.
  // SECURITY_ALERTS_REALTIME: true,
  // SECURITY_ALERT_POLL_MS: 15000,
};
