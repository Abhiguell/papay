// Papay — wallet-operations Edge Function (Deno)
//
// Optional server-side gateway for financial operations. It verifies the
// caller's JWT, validates the payload, then calls the atomic PostgreSQL RPC
// *as the caller* (the user's Authorization header is forwarded). It never
// uses the service_role key, so RLS and the RPC's own checks still apply.
//
// Enable it in the frontend with USE_EDGE_FUNCTIONS=true in .env.
// Deploy:  supabase functions deploy wallet-operations

import { createClient } from "jsr:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

type Action = "topup" | "withdraw" | "transfer" | "pay_qris";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

const isWholeAmount = (v: unknown) =>
  typeof v === "string" ? /^[0-9]{1,12}$/.test(v) : Number.isSafeInteger(v) && (v as number) > 0;

const isKey = (v: unknown) => typeof v === "string" && v.length >= 8 && v.length <= 100;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const authHeader = req.headers.get("Authorization");
  if (!authHeader?.startsWith("Bearer ")) return json({ error: "Sesi tidak valid." }, 401);

  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_ANON_KEY")!,
    { global: { headers: { Authorization: authHeader } }, auth: { persistSession: false } },
  );

  const { data: userData, error: userError } = await supabase.auth.getUser(
    authHeader.replace("Bearer ", ""),
  );
  if (userError || !userData?.user) return json({ error: "Sesi tidak valid." }, 401);

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ error: "Body harus JSON." }, 400);
  }

  const action = body.action as Action;
  const p = (body.payload ?? {}) as Record<string, unknown>;
  if (!isWholeAmount(p.amount)) return json({ error: "Nominal tidak valid." }, 400);
  if (!isKey(p.idempotency_key)) return json({ error: "Kunci transaksi tidak valid." }, 400);

  let rpc: { fn: string; args: Record<string, unknown> };
  switch (action) {
    case "topup":
      rpc = {
        fn: "topup_wallet",
        args: {
          p_amount: p.amount,
          p_payment_method: p.payment_method,
          p_provider: p.provider,
          p_idempotency_key: p.idempotency_key,
        },
      };
      break;
    case "withdraw":
      rpc = {
        fn: "withdraw_wallet",
        args: {
          p_amount: p.amount,
          p_bank_name: p.bank_name,
          p_account_number: p.account_number,
          p_idempotency_key: p.idempotency_key,
        },
      };
      break;
    case "transfer":
      rpc = {
        fn: "transfer_funds",
        args: {
          p_recipient_email: p.recipient_email,
          p_amount: p.amount,
          p_note: p.note ?? null,
          p_idempotency_key: p.idempotency_key,
        },
      };
      break;
    case "pay_qris":
      rpc = {
        fn: "pay_qris",
        args: {
          p_merchant_code: p.merchant_code,
          p_amount: p.amount,
          p_idempotency_key: p.idempotency_key,
        },
      };
      break;
    default:
      return json({ error: "Aksi tidak dikenal." }, 400);
  }

  const { data, error } = await supabase.rpc(rpc.fn, rpc.args);
  if (error) return json({ error: error.message, hint: error.hint ?? null }, 400);
  return json({ data });
});
