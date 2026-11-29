// Copy to security-lab/config.js (or run scripts/generate-env.sh). Public values only.
// The anon key is only used to sign the admin in with their Papay account; the
// Security Lab never reads Papay tables directly.
export default {
  SUPABASE_URL: "https://your-project-ref.supabase.co",
  SUPABASE_ANON_KEY: "your-anon-or-publishable-key",
  // Flask API (must be loopback)
  LAB_API_URL: "http://127.0.0.1:5800",
  // Where "Back to Papay" links point
  PAPAY_URL: "http://localhost:5500",
};
