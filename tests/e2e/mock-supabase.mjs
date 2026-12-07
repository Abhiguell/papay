// TEST-ONLY stand-in for the Supabase HTTP API, backed by a real PostgreSQL
// database that has the Papay migrations applied.
//
//  - /auth/v1/*  minimal GoTrue-compatible endpoints (signup, password login,
//                refresh, user, logout, recover). Users are real auth.users rows,
//                so the signup trigger creates profile + wallet.
//  - /functions/v1/security-lab-gateway  the real gateway.js, calling the lab_*
//                functions as service_role (like the deployed Edge Function).
//  - /rest/v1/*  the subset of PostgREST that supabase-js uses in this app.
//                Every request runs inside a transaction as role `authenticated`
//                (or `anon`) with request.jwt.claims set, so Row Level Security,
//                grants and the RPC functions are enforced by PostgreSQL itself.
//
// Never use this in production; it exists so the browser tests exercise the
// real SQL without a Supabase project.
import http from "node:http";
import crypto from "node:crypto";
import pg from "pg";
// The REAL gateway logic, exactly as deployed in the Edge Function.
import { handleGatewayRequest } from "../../supabase/functions/security-lab-gateway/gateway.js";

pg.types.setTypeParser(1700, (v) => (v === null ? null : Number(v))); // numeric -> number like PostgREST

const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
export const ANON_KEY = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ role: "anon", iss: "papay-test" })}.test`;
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const IDENT = /^[a-z_][a-z0-9_]*$/;

function makeSession(user) {
  const now = Math.floor(Date.now() / 1000);
  const access_token = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ sub: user.id, role: "authenticated", email: user.email, exp: now + 3600, iat: now, aud: "authenticated" })}.test`;
  return { access_token, token_type: "bearer", expires_in: 3600, expires_at: now + 3600, refresh_token: crypto.randomUUID(), user: publicUser(user) };
}
function publicUser(u) {
  return {
    id: u.id, aud: "authenticated", role: "authenticated", email: u.email,
    email_confirmed_at: new Date().toISOString(), user_metadata: u.raw_user_meta_data || {}, app_metadata: { provider: "email" },
    identities: [{ id: u.id, provider: "email" }], created_at: u.created_at,
  };
}
function claimsFrom(req) {
  const h = req.headers.authorization || "";
  const tok = h.replace(/^Bearer /, "");
  try {
    return JSON.parse(Buffer.from(tok.split(".")[1], "base64url").toString());
  } catch {
    return { role: "anon" };
  }
}

// ----------------------------------------------------------------- REST helpers
function splitTop(s) {
  const out = []; let depth = 0, cur = "", quote = false;
  for (const ch of s) {
    if (ch === '"') quote = !quote;
    if (!quote && ch === "(") depth++;
    if (!quote && ch === ")") depth--;
    if (!quote && depth === 0 && ch === ",") { out.push(cur); cur = ""; continue; }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

function filterSql(col, expr, params) {
  if (!IDENT.test(col)) throw Object.assign(new Error(`bad column ${col}`), { status: 400 });
  let negate = false;
  if (expr.startsWith("not.")) { negate = true; expr = expr.slice(4); }
  const dot = expr.indexOf(".");
  const op = expr.slice(0, dot);
  const val = expr.slice(dot + 1);
  const p = (v) => { params.push(v); return `$${params.length}`; };
  let sql;
  switch (op) {
    case "eq": sql = `"${col}" = ${p(val)}`; break;
    case "neq": sql = `"${col}" <> ${p(val)}`; break;
    case "gt": sql = `"${col}" > ${p(val)}`; break;
    case "gte": sql = `"${col}" >= ${p(val)}`; break;
    case "lt": sql = `"${col}" < ${p(val)}`; break;
    case "lte": sql = `"${col}" <= ${p(val)}`; break;
    case "like": sql = `"${col}"::text like ${p(val.replace(/\*/g, "%"))}`; break;
    case "ilike": sql = `"${col}"::text ilike ${p(val.replace(/\*/g, "%"))}`; break;
    case "is": sql = `"${col}" is ${val === "null" ? "null" : val === "true" ? "true" : "false"}`; break;
    case "in": {
      const items = splitTop(val.replace(/^\(|\)$/g, "")).map((x) => x.replace(/^"|"$/g, ""));
      sql = `"${col}"::text = any(${p(items)}::text[])`;
      break;
    }
    default: throw Object.assign(new Error(`unsupported operator ${op}`), { status: 400 });
  }
  return negate ? `not (${sql})` : sql;
}

function buildWhere(url, params) {
  const clauses = [];
  for (const [k, v] of url.searchParams) {
    if (["select", "order", "limit", "offset", "columns", "on_conflict"].includes(k)) continue;
    if (k === "or") {
      const parts = splitTop(v.replace(/^\(|\)$/g, "")).map((c) => {
        const i = c.indexOf(".");
        return filterSql(c.slice(0, i), c.slice(i + 1), params);
      });
      clauses.push(`(${parts.join(" or ")})`);
    } else clauses.push(filterSql(k, v, params));
  }
  return clauses.length ? ` where ${clauses.join(" and ")}` : "";
}

function selectList(url) {
  const s = (url.searchParams.get("select") || "*").trim();
  if (s === "*") return "*";
  return s.split(",").map((c) => {
    const n = c.trim();
    if (!IDENT.test(n)) throw Object.assign(new Error(`bad select ${n}`), { status: 400 });
    return `"${n}"`;
  }).join(", ");
}

async function withRole(pool, claims, meta, fn) {
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query(claims.sub ? "set local role authenticated" : "set local role anon");
    await client.query("select set_config('request.jwt.claims', $1, true)", [JSON.stringify(claims)]);
    // Like Supabase: request headers (client IP, user agent) are visible to SQL.
    await client.query("select set_config('request.headers', $1, true)", [JSON.stringify(meta || {})]);
    const result = await fn(client);
    await client.query("commit");
    return result;
  } catch (err) {
    await client.query("rollback").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// ----------------------------------------------------------------- server
export function startMockSupabase({ port, database, host, gatewaySecret = "" }) {
  const pool = new pg.Pool({ database, host, port: Number(process.env.PGPORT || 5432), user: "postgres", max: 10 });
  const refreshTokens = new Map();

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "Content-Range",
      ...headers,
    });
    res.end(body === undefined ? "" : JSON.stringify(body));
  };
  const pgError = (res, err) => {
    const status = err.status || (err.code === "42501" ? 403 : err.code === "28000" ? 401 : 400);
    send(res, status, { code: err.code || "PGRST000", message: err.message, hint: err.hint || null, details: err.detail || null });
  };

  const server = http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET,POST,PATCH,PUT,DELETE,HEAD,OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "600",
      });
      return res.end();
    }
    const url = new URL(req.url, `http://${req.headers.host}`);
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : null;

    try {
      // ------------------------------------------------------------- auth
      if (url.pathname === "/auth/v1/signup" && req.method === "POST") {
        const email = String(body.email).toLowerCase();
        const exists = await pool.query("select 1 from auth.users where lower(email) = $1", [email]);
        if (exists.rowCount) return send(res, 422, { code: 422, error_code: "user_already_exists", msg: "User already registered" });
        if (String(body.password).length < 6) return send(res, 422, { code: 422, msg: "Password should be at least 6 characters." });
        const { rows } = await pool.query(
          "insert into auth.users (email, raw_user_meta_data, encrypted_password) values ($1, $2, $3) returning *",
          [email, body.data || {}, sha(body.password)]);
        const s = makeSession(rows[0]);
        refreshTokens.set(s.refresh_token, rows[0].id);
        return send(res, 200, s);
      }
      if (url.pathname === "/auth/v1/token") {
        const grant = url.searchParams.get("grant_type");
        let user;
        if (grant === "password") {
          const { rows } = await pool.query("select * from auth.users where lower(email) = lower($1) and encrypted_password = $2", [body.email, sha(body.password)]);
          if (!rows.length) return send(res, 400, { error: "invalid_grant", error_description: "Invalid login credentials" });
          user = rows[0];
        } else if (grant === "refresh_token") {
          const id = refreshTokens.get(body.refresh_token);
          if (!id) return send(res, 400, { error: "invalid_grant", error_description: "Invalid Refresh Token" });
          user = (await pool.query("select * from auth.users where id = $1", [id])).rows[0];
        } else return send(res, 400, { error: "unsupported_grant_type" });
        const s = makeSession(user);
        refreshTokens.set(s.refresh_token, user.id);
        return send(res, 200, s);
      }
      if (url.pathname === "/auth/v1/user") {
        const claims = claimsFrom(req);
        if (!claims.sub) return send(res, 401, { msg: "invalid JWT" });
        if (req.method === "PUT" && body?.password) {
          await pool.query("update auth.users set encrypted_password = $2 where id = $1", [claims.sub, sha(body.password)]);
        }
        const { rows } = await pool.query("select * from auth.users where id = $1", [claims.sub]);
        return send(res, 200, publicUser(rows[0]));
      }
      if (url.pathname === "/auth/v1/logout") return send(res, 204);
      if (url.pathname === "/auth/v1/recover") return send(res, 200, {});

      // ------------------------------------------------------------- lab gateway
      if (url.pathname === "/functions/v1/security-lab-gateway") {
        const result = await handleGatewayRequest(
          {
            method: req.method,
            // Supabase's edge proxy adds the caller's IP as x-forwarded-for.
            header: (n) => (n.toLowerCase() === "x-forwarded-for" ? req.socket.remoteAddress : req.headers[n.toLowerCase()]) ?? null,
            bodyText: raw,
          },
          {
            secret: gatewaySecret,
            now: () => Date.now(),
            rpc: async (fn, args) => {
              if (!IDENT.test(fn)) return { error: { message: "bad function" } };
              const keys = Object.keys(args);
              const client = await pool.connect();
              try {
                await client.query("begin");
                await client.query("set local role service_role");
                const r = await client.query(`select public."${fn}"(${keys.map((k, i) => `"${k}" => $${i + 1}`).join(", ")}) as r`, keys.map((k) => args[k]));
                await client.query("commit");
                return { data: r.rows[0].r };
              } catch (err) {
                await client.query("rollback").catch(() => {});
                return { error: { message: err.message } };
              } finally {
                client.release();
              }
            },
            getUser: async (token) => {
              let c;
              try { c = JSON.parse(Buffer.from(String(token).split(".")[1], "base64url").toString()); } catch { return null; }
              if (!c.sub || c.role !== "authenticated" || c.exp < Date.now() / 1000) return null;
              const { rows } = await pool.query("select id from auth.users where id = $1", [c.sub]);
              return rows[0] || null;
            },
          });
        return send(res, result.status, result.body);
      }

      // ------------------------------------------------------------- rpc
      const claims = claimsFrom(req);
      const meta = { "x-forwarded-for": req.socket.remoteAddress || "", "user-agent": req.headers["user-agent"] || "" };
      const rpc = /^\/rest\/v1\/rpc\/([a-z_]+)$/.exec(url.pathname);
      if (rpc) {
        const fn = rpc[1];
        const args = body || {};
        const keys = Object.keys(args);
        keys.forEach((k) => { if (!IDENT.test(k)) throw Object.assign(new Error("bad arg"), { status: 400 }); });
        const sql = `select * from public."${fn}"(${keys.map((k, i) => `"${k}" => $${i + 1}`).join(", ")})`;
        const result = await withRole(pool, claims, meta, (c) => c.query(sql, keys.map((k) => args[k])));
        const scalar = result.fields.length === 1 && result.fields[0].name === fn;
        return send(res, 200, scalar ? result.rows[0]?.[fn] ?? null : result.rows);
      }

      // ------------------------------------------------------------- tables
      const tbl = /^\/rest\/v1\/([a-z_]+)$/.exec(url.pathname);
      if (!tbl) return send(res, 404, { message: "not found" });
      const table = `public."${tbl[1]}"`;
      const params = [];
      const where = buildWhere(url, params);
      const wantsObject = (req.headers.accept || "").includes("vnd.pgrst.object");
      const prefer = req.headers.prefer || "";
      const returnRep = prefer.includes("return=representation");

      if (req.method === "GET" || req.method === "HEAD") {
        let sql = `select ${selectList(url)} from ${table}${where}`;
        const order = url.searchParams.get("order");
        if (order) {
          sql += " order by " + order.split(",").map((o) => {
            const [col, dir = "asc"] = o.split(".");
            if (!IDENT.test(col)) throw new Error("bad order");
            return `"${col}" ${dir === "desc" ? "desc" : "asc"}`;
          }).join(", ");
        }
        const limit = url.searchParams.get("limit");
        const offset = url.searchParams.get("offset");
        if (limit) sql += ` limit ${Number(limit)}`;
        if (offset) sql += ` offset ${Number(offset)}`;
        const { rows, total } = await withRole(pool, claims, meta, async (c) => {
          const r = await c.query(sql, params);
          let t = null;
          if (prefer.includes("count=exact")) t = Number((await c.query(`select count(*) from ${table}${where}`, params)).rows[0].count);
          return { rows: r.rows, total: t };
        });
        const start = Number(offset || 0);
        const headers = total !== null ? { "Content-Range": `${start}-${start + rows.length - 1}/${total}` } : {};
        if (req.method === "HEAD") return send(res, 200, undefined, headers);
        if (wantsObject) {
          if (rows.length !== 1) return send(res, 406, { code: "PGRST116", message: "JSON object requested, multiple (or no) rows returned", details: `The result contains ${rows.length} rows`, hint: null });
          return send(res, 200, rows[0], headers);
        }
        return send(res, 200, rows, headers);
      }

      if (req.method === "POST") {
        const items = Array.isArray(body) ? body : [body];
        const cols = Object.keys(items[0]);
        cols.forEach((c) => { if (!IDENT.test(c)) throw new Error("bad col"); });
        const values = items.map((it) => `(${cols.map((c) => { params.push(it[c]); return `$${params.length}`; }).join(", ")})`).join(", ");
        const rows = await withRole(pool, claims, meta, async (c) => (await c.query(`insert into ${table} (${cols.map((c2) => `"${c2}"`).join(", ")}) values ${values} returning *`, params)).rows);
        return returnRep ? send(res, 201, wantsObject ? rows[0] : rows) : send(res, 201);
      }

      if (req.method === "PATCH") {
        Object.keys(body).forEach((c) => { if (!IDENT.test(c)) throw new Error("bad col"); });
        // Filter params come first ($1..$n), SET values after them.
        const setSql = Object.keys(body).map((c, i) => `"${c}" = $${params.length + i + 1}`).join(", ");
        const all = [...params, ...Object.values(body)];
        const rows = await withRole(pool, claims, meta, async (c) => (await c.query(`update ${table} set ${setSql}${where} returning *`, all)).rows);
        if (!returnRep) return send(res, 204);
        if (wantsObject) return rows.length === 1 ? send(res, 200, rows[0]) : send(res, 406, { code: "PGRST116", message: "JSON object requested, multiple (or no) rows returned" });
        return send(res, 200, rows);
      }

      if (req.method === "DELETE") {
        const rows = await withRole(pool, claims, meta, async (c) => (await c.query(`delete from ${table}${where} returning *`, params)).rows);
        return returnRep ? send(res, 200, rows) : send(res, 204);
      }
      return send(res, 405, { message: "method not allowed" });
    } catch (err) {
      return pgError(res, err);
    }
  });

  return new Promise((resolve) => server.listen(port, () => resolve({ server, pool })));
}
