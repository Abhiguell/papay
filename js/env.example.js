// Copy to js/env.js (or run scripts/generate-env.sh). Public anon key only.
export default {
  SUPABASE_URL: "https://your-project-ref.supabase.co",
  SUPABASE_ANON_KEY: "your-anon-or-publishable-key",
  USE_EDGE_FUNCTIONS: false,
  // Papay Security Lab: local educational simulation service (lab-service/)
  ENABLE_SECURITY_LAB: false,
  LAB_API_URL: "http://127.0.0.1:5800",
  // Pay lab ransom demands with the real Papay balance (training merchant, refundable).
  LAB_REAL_PAYMENT: false,
};
