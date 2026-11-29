// Papay — security-lab-gateway Edge Function (Deno)
//
// Backend-to-backend entry point for the Papay Security Lab. Requests are
// authenticated with an HMAC signature (shared secret LAB_GATEWAY_SECRET), not
// with a user JWT, so this function is deployed with verify_jwt = false
// (see supabase/config.toml). All logic lives in gateway.js.
//
// Secrets (Supabase dashboard -> Edge Functions -> Secrets, or `supabase secrets set`):
//   LAB_GATEWAY_SECRET          at least 32 random characters, shared with the lab service
//   SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY   provided by Supabase automatically
//
// The service_role key never leaves Supabase. No CORS headers are sent, so
// browsers cannot call this function.
//
// Deploy:  supabase functions deploy security-lab-gateway --no-verify-jwt

import { createClient } from "jsr:@supabase/supabase-js@2";
import { handleGatewayRequest } from "./gateway.js";

const service = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false, autoRefreshToken: false } },
);

Deno.serve(async (req) => {
  const bodyText = req.method === "POST" ? await req.text() : "";
  const result = await handleGatewayRequest(
    { method: req.method, header: (name) => req.headers.get(name), bodyText },
    {
      secret: Deno.env.get("LAB_GATEWAY_SECRET") ?? "",
      now: () => Date.now(),
      rpc: (fn: string, args: Record<string, unknown>) => service.rpc(fn, args),
      getUser: async (token: string) => {
        const { data, error } = await service.auth.getUser(token);
        return error ? null : data.user;
      },
    },
  );
  return new Response(JSON.stringify(result.body), {
    status: result.status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
});
