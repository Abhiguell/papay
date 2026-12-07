# Papay + Papay Security Lab — setup and operations guide

This is the end-to-end guide for running both applications together. Details live in
[README.md](../README.md) (Papay) and [SECURITY_LAB.md](SECURITY_LAB.md) (Security Lab).

```
Papay              http://localhost:5500   static site (this folder)
Security Lab       http://localhost:5600   static site (security-lab/)
Security Lab API   http://127.0.0.1:5800   Flask + SQLite (lab-service/), loopback only
Supabase           your project            Auth, PostgreSQL + RLS, Realtime, Edge Function security-lab-gateway
```

## 1. Installation

Requirements: a Supabase project, Python 3.10+, and any static file server (Python's
built-in one is used below). Node.js is needed only for the test suites.

```bash
git clone https://github.com/Abhiguell/papay.git
```

```bash
cd papay
```

```bash
git switch feature/papay-security-integration
```

## 2. Environment variables

| Variable | Where it lives | Secret? | Purpose |
|---|---|---|---|
| `SUPABASE_URL`, `SUPABASE_ANON_KEY` | `.env` → `js/env.js`, `security-lab/config.js` | No (public) | Browser clients. Never the service_role key: `generate-env.sh` refuses it |
| `USE_EDGE_FUNCTIONS` | `.env` | No | Route wallet operations through `wallet-operations` |
| `ENABLE_SECURITY_LAB`, `LAB_APP_URL` | `.env` | No | Show admins the link to the Security Lab |
| `LAB_API_URL`, `PAPAY_URL` | `.env` → `security-lab/config.js` | No | Where the Lab frontend finds its API / links back |
| `SECURITY_ALERTS_REALTIME` | `js/env.js` (optional) | No | `false` disables Realtime and uses polling only |
| `SECURITY_ALERT_POLL_MS` | `js/env.js` (optional) | No | Polling interval for the fallback (2000–120000, default 15000) |
| `LAB_GATEWAY_SECRET` | Supabase Edge Function secret **and** lab-service environment | **Yes** | HMAC secret shared by the two backends only (32+ chars) |
| `LAB_GATEWAY_URL` | lab-service environment | No | `https://<ref>.supabase.co/functions/v1/security-lab-gateway` |
| `LAB_PORT`, `LAB_ALLOWED_ORIGINS`, `LAB_BASE_DIR`, `LAB_SYNC_INTERVAL` | lab-service environment | No | See SECURITY_LAB.md |

Create `.env` from the template and generate both browser configs:

```bash
cp .env.example .env
```

```bash
./scripts/generate-env.sh
```

On Windows without bash, copy `js/env.example.js` to `js/env.js` and
`security-lab/config.example.js` to `security-lab/config.js` and fill them in by hand.

## 3. Supabase setup

1. **Auth**: enable Email; set Site URL `http://localhost:5500` and add the redirect URLs
   from README §2.
2. **Migrations** (in order, never destructive; existing rows are kept):

   | File | Adds |
   |---|---|
   | `0001`–`0003` | Papay schema, RLS, wallet functions (existing) |
   | `0004` | Legacy training-payment merchant + refund from the old lab (optional; nothing new uses it) |
   | `0005` | Roles, account status, simulation consent, audit log, admin functions |
   | `0006` | Security Lab gateway functions (service_role only), nonce table |
   | `0007` | `security_events`, event ingest/sync, acknowledge/display RPCs, virtual ransom payment |
   | `0008` | Log of suspicious attempts (`security_attempts`): who, IP, browser, when, what; admin view; 90-day retention |
   | `0009` | Attack log of simulations: real attacker (admins only, `security_event_attackers`) and fictional indicators for the victim |

   ```bash
   npx supabase link --project-ref YOUR_PROJECT_REF
   ```

   ```bash
   npx supabase db push
   ```

   Or paste each file into the SQL editor in order.
3. **Realtime**: migration `0007` adds `public.security_events` to the `supabase_realtime`
   publication when it exists. Check **Database → Publications** (or Replication) that the
   table is listed. RLS applies to Realtime, so a user only receives their own events.
4. **Gateway**: set the secret and deploy (no JWT verification: it is HMAC-signed):

   ```bash
   npx supabase secrets set LAB_GATEWAY_SECRET=<32+ random characters>
   ```

   ```bash
   npx supabase functions deploy security-lab-gateway --no-verify-jwt
   ```

5. **First admin**: register the account in Papay, then in the SQL editor:

   ```sql
   select private.set_user_role('you@example.com', 'admin');
   ```

## 4. RLS and authorization summary

| Data | Users | Admins | Security Lab |
|---|---|---|---|
| Own profile, wallet, transactions, payment methods, notifications | Read own (some columns editable) | Same as users: own rows only | None |
| Other users' finances | Never | Never | Never |
| `role`, `account_status` | Read own; cannot change | Cannot change from the app | None |
| Simulation consent | Change own via `set_simulation_consent` | Cannot opt in | Reads eligibility via gateway |
| User directory, totals | – | `admin_*` functions (role checked in the database) | Target list via gateway |
| `security_events` | Read own; acknowledge / mark shown via RPC; pay own ransom via RPC | No direct access (counts in `admin_overview`) | Create / sync via gateway only |
| `audit_log` | – | Read via `admin_recent_audit` | Written by the functions |
| `security_attempts` (denied attempts) | – | Read via `admin_security_attempts` | Gateway writes forged/replayed requests and non-admin Lab sign-ins via `lab_record_attempt` |

Frontend checks (hidden links, redirects) are conveniences only; every decision above
is enforced in PostgreSQL.

## 5. Starting the three processes

**Papay** (terminal 1, repository root):

```bash
python -m http.server 5500
```

**Security Lab API** (terminal 2):

```bash
cd lab-service
```

```bash
python -m venv .venv
```

Activate the venv (`.venv\Scripts\activate` on Windows, `source .venv/bin/activate` elsewhere), then:

```bash
pip install -r requirements.txt
```

Set `LAB_GATEWAY_URL` and `LAB_GATEWAY_SECRET` in that shell, then:

```bash
python run_lab.py
```

**Security Lab frontend** (terminal 3, repository root):

```bash
python -m http.server 5600 --directory security-lab
```

## 6. Simulation workflow (acceptance path)

1. Admin logs in to Papay → **Admin Dashboard** → **Buka Security Lab**.
2. Admin signs in to the Security Lab with the same Papay account (role verified by Papay).
3. A user has opted in under **Pengaturan → Simulasi Keamanan**.
4. Admin → **New simulation**: picks a scenario and exactly one eligible user → **Create**.
5. **Start simulation**: the Lab re-checks the target with Papay, records the simulation and
   sends the signed event; Papay validates it and stores it in `security_events`.
6. The user's Papay homepage shows the **SECURITY ALERT** pop-up within seconds, without a
   refresh (Realtime, or polling if Realtime is unavailable), labelled **SIMULASI**.
7. **View Details** opens the incident in the **Security Center**; **Acknowledge** saves the
   acknowledgement in Supabase so the pop-up never returns. Each incident is shown once;
   events that arrived while the user was offline appear after the next login, one at a
   time.
8. Ransomware: the pop-up includes a ransom note with five synthetic documents and
   **Pay Ransom**. Paying debits the virtual Papay balance once (atomic RPC), records
   "Ransomware Simulation Payment / Completed — Simulation", marks the documents Recovered
   and the incident Paid; the balance on the dashboard updates immediately.
9. The admin advances the lifecycle (Detected → Contained → Resolved, or Stop); each step
   is synced to the user's incident timeline. **Monitoring** shows delivery logs and failed
   deliveries (with retry); **Reports** export JSON/CSV.

## 7. Running the tests

| Suite | Command | Needs |
|---|---|---|
| Database (262 checks + concurrency) | `PGHOST=localhost PGPORT=5432 PGUSER=postgres tests/run-sql-tests.sh` | PostgreSQL 15+ with `psql` |
| Gateway unit tests (19) | `node --test tests/gateway/gateway.test.mjs` | Node 20+ |
| Lab API (48) | `cd lab-service && python -m pytest` | The lab venv |
| End-to-end (53 journeys) | `cd tests/e2e && npm install && PGHOST=localhost PGPORT=5432 LAB_PYTHON=<venv python> node run-e2e.mjs` | PostgreSQL server (no `psql` needed), Playwright |

E2E notes: set `PW_CHANNEL=msedge` (or `chrome`) to use an installed browser. The suite
runs the real Flask API and the real `gateway.js` against PostgreSQL; the mock has no
Realtime server, so the pop-up journeys exercise the polling fallback.

## 8. Known limitations

* The Realtime path is not covered by automated tests (no Realtime server locally); the
  polling fallback is. Verify Realtime once against your Supabase project (step 6 above
  should take under a second).
* The Deno wrapper of the gateway (`index.ts`) was not executed locally; the logic it
  wraps (`gateway.js`) is fully tested.
* Lab admin sessions live in memory: restarting `run_lab.py` signs admins out.
* `SECURITY_ALERTS_REALTIME`/`SECURITY_ALERT_POLL_MS` are not generated by
  `generate-env.sh`; add them to `js/env.js` by hand if you need non-default values.
