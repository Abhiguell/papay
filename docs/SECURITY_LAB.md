# Papay Security Lab

A separate admin application for **controlled, status-only security simulations**
against Papay accounts that have explicitly opted in. It is for cybersecurity
education and defensive practice.

> **What it never does.** No file on any device is created, read, encrypted, moved or
> deleted. No command is executed, nothing is scanned or propagated and no credential is
> captured. The Lab itself never touches a wallet: the only money movement is a
> **virtual** ransom payment that the target user chooses to make in Papay (section 4).
> Every simulation and every event is labelled **SIMULATION**.

## 1. Architecture

```
 Papay (static, :5500)                    Supabase (Papay's project)
 ┌───────────────────────────┐            ┌──────────────────────────────────────┐
 │ Admin Dashboard ──link──┐ │            │ Auth, PostgreSQL + RLS               │
 └─────────────────────────┼─┘            │ lab_* functions (service_role only)  │
                           │              │ Edge Function: security-lab-gateway  │
 Security Lab (static, :5600)             │   HMAC-signed, no CORS, holds the    │
 ┌───────────────────────────┐            │   service_role key in its secrets    │
 │ security-lab/index.html   │            └───────────────▲──────────────────────┘
 │ admin signs in with Papay │                            │ signed HTTPS (backend → backend)
 │ credentials (anon key)    │            ┌───────────────┴──────────────────────┐
 └────────────┬──────────────┘            │ Lab API: lab-service/ (Flask)        │
              │ bearer lab session        │ 127.0.0.1:5800, loopback only        │
              └──────────────────────────▶│ SQLite: data/simulations.sqlite3     │
                                          └──────────────────────────────────────┘
```

* **Papay** and the **Security Lab** are separate apps with separate origins. Papay shows
  admins a link only ("Buka Security Lab"); the old embedded lab pages are gone.
* The **Lab API never holds database credentials**. It knows one shared secret,
  `LAB_GATEWAY_SECRET`, which only lets it ask the gateway three questions:
  `verify_admin`, `list_targets`, `check_target`, plus the event actions
  `deliver_event`, `update_event_status`, `get_event_status`.
* The **gateway** (`supabase/functions/security-lab-gateway/`) verifies every request:
  HMAC-SHA256 over `timestamp.nonce.body`, a 5-minute clock window, a single-use nonce
  stored in Postgres (replays are refused), a 16 KB body limit and strict parameter
  validation. Its logic lives in `gateway.js`, a plain module that the e2e tests run
  unchanged.
* The **database functions** it calls (`lab_get_admin`, `lab_list_targets`,
  `lab_check_target`, `lab_gateway_claim_nonce`, migration `0006`) are executable only by
  `service_role`. Browsers cannot call them, even when signed in as an admin.

### Sign-in

1. The admin enters their Papay email and password on the Security Lab page.
2. supabase-js (public anon key) returns a Papay access token.
3. The page sends it once to `POST /api/v1/session`; the Lab API asks the gateway
   `verify_admin`, which validates the token with Supabase Auth and checks
   `role = 'admin'` and `account_status = 'active'` in the database.
4. Only then does the Lab API issue its own random session token (8 h, in memory). The
   page signs the Papay session out and keeps only the lab token in `sessionStorage`.

A normal user gets "Only active Papay admins can use the Security Lab". A role stored in
the browser is never trusted.

## 2. Targeting exactly one opted-in user

A user is eligible only if the account exists, is `active`, has role `user` (never
`admin`) and has opted in under **Papay → Pengaturan → Simulasi Keamanan**.

* The target picker lists users with ID, name, email, role, status and consent; ineligible
  rows show the reason and cannot be selected.
* The API accepts exactly one UUID string in `target_user_id`. Arrays, lists, bulk fields
  and unknown fields are rejected with 400.
* Eligibility is checked by Papay (`check_target`) **when the simulation is created and
  again when it is started**. Revoking consent, suspension or promotion to admin blocks
  the next start immediately. Each check is written to Papay's `audit_log` with the
  verified admin as actor.

## 3. Simulation lifecycle

```
created → running → detected → contained → resolved
   └──────────┴──────────┴───────────┴──→ stopped
```

| Type | Severity | What the scenario describes |
|---|---|---|
| Suspicious Login | medium | Sign-in from an unfamiliar device and country |
| Phishing Attempt | medium | Look-alike "verify your wallet" email |
| Unusual Transaction Pattern | high | Rapid fictional transfer attempts (text only) |
| Ransomware | high | Five **synthetic** documents marked "encrypted (simulated)", a simulated ransom amount |

* IDs look like `SIM-2026-001`; the simulation ID is also the incident ID.
* Transitions are enforced server-side (HTTP 409 for anything out of order) and use a
  compare-and-set update, so two admins cannot advance the same simulation twice.
* Ransomware: the five documents are rows with a name, kind and status
  (`unaffected → encrypted_simulated → recovered`). Resolving or stopping marks them
  recovered (`incident_response`). The ransom amount (default Rp 50.000, virtual) and
  `payment_status` are stored for the Phase 4/5 wallet payment flow.
* Each simulation shows what happens, why the alert fires, red flags and recommended
  defensive actions, plus a timeline.

## 4. Event delivery and the virtual ransom payment

```
Admin starts simulation -> Lab re-checks target -> status 'running' + outbox row (one SQLite transaction)
   -> signed deliver_event -> gateway validates -> lab_ingest_security_event():
        eligible again? same user if the incident already exists? -> insert security_events + notification
   -> later steps (detected / contained / resolved / stopped) -> update_event_status
```

* **`public.security_events`** (migration `0007`): one row per incident, `incident_id`
  unique, `user_id` references `auth.users`, `is_simulation` is always true. RLS lets a user
  select only their own rows; there are no insert/update/delete grants. Users change only
  `displayed_at` / `acknowledged_at` through `mark_security_event_displayed` and
  `acknowledge_security_event`. The table is added to `supabase_realtime` for Phase 5.
* **Idempotent**: re-delivering an incident returns `duplicate`; delivering the same
  incident ID for another user is refused (`incident_conflict`) and audited, so a
  manipulated request can never move an event to a different account.
* **Eligibility at delivery**: if consent was revoked between start and delivery, Papay
  answers `target_ineligible`; the Lab marks the delivery **rejected** (final, no retries).
* **Outbox, logs and retries** (`event_deliveries` in SQLite): each delivery records status
  (`pending`, `delivered`, `failed`, `rejected`), attempts, last error and the next attempt
  time. Failures retry with backoff (30 s doubling to 15 min) from a background loop in
  `run_lab.py` (`LAB_SYNC_INTERVAL`), or immediately with **Retry failed** on the
  simulation page. Status updates wait until the incident exists in Papay. Failed and
  rejected deliveries are listed on **Monitoring**.
* **Virtual ransom payment** (`pay_simulation_ransom(p_incident_id, p_idempotency_key)`):
  called by the signed-in target for their own ransomware incident. In one transaction it
  locks the event and the caller's wallet, takes the amount from the incident (never from
  the browser), checks the balance (and the `balance >= 0` constraint), debits the existing
  wallet, inserts a row in the existing `transactions` table (`Ransomware Simulation
  Payment`, status `completed_simulation`, `incident_id`, `reference_id` = event), marks
  the five synthetic documents `recovered` (`ransom_payment`), sets `payment_status = 'paid'`
  and sends a notification. A second click (same or new key) returns the original payment;
  a unique index on `transactions.incident_id` is the last line of defence. Finished
  incidents and other users' incidents cannot be paid.
* The Lab reads the payment back (`get_event_status`) when the simulation is opened and in
  the background loop, then shows **Paid (virtual)** and the recovered documents.
* Papay's history shows the payment as **Ransomware Simulation Payment** with status
  **Completed — Simulation** and the incident ID.

### What the target user sees in Papay

* **Homepage pop-up** (`js/security-alerts.js`): a **SECURITY ALERT** modal with the
  **SIMULASI** badge, incident ID, severity, status and time, plus **View Details** and
  **Acknowledge**. It appears automatically: Supabase Realtime (INSERT on
  `security_events`, filtered to the user, RLS enforced) with a polling fallback, so no
  refresh is needed. Each incident is shown once (`displayed_at` is saved when it opens);
  acknowledged events never return; events that arrived while the user was away are shown
  after the next login, oldest first, one at a time. Closing with X or Escape keeps the
  event unacknowledged in the Security Center.
* **Lock mode** (ransomware only): while the incident is active (running, detected or
  contained), unpaid and not yet answered, the pop-up locks Papay like a real ransom
  screen. There is no close button, Escape and clicks outside do nothing, and the lock
  returns on every Papay page and after a refresh. The only choices are **Pay Ransom**
  (virtual balance) and **Jangan bayar** (acknowledge without paying, which is the right
  real-world answer). It unlocks by itself, without a refresh, when the admin resolves or
  stops the simulation. Logout and the SIMULASI label stay visible, and only the Papay
  interface is locked: no wallet or transaction is frozen on the server. Other pages check
  for an active lock when they open; new alerts still appear on the homepage.
* **Ransom note** (ransomware only): the five synthetic documents marked
  "Terenkripsi (simulasi)" and **Pay Ransom**, with a confirmation step. Paying calls
  `pay_simulation_ransom`, updates the dashboard balance immediately, and shows the
  documents as Recovered and the payment as Paid.
* **Security Center** (`pages/security-center.html`): the user's own events with incident
  ID, type, severity, time, status and acknowledgement; each incident has an overview,
  what happened, why the alert fired, red flags, a timeline, recommended defensive
  actions, the ransom note (with Pay Ransom while payable) and **Acknowledge**. Every page
  states that this was a controlled simulation, not a real compromise.
* **Dashboard indicators**: a shield button with a badge for unacknowledged alerts, and a
  "Keamanan Akun" card with the latest event.

### Attack log of simulations (migration `0009`)

Every simulated attack is listed for admins under **Admin Dashboard → Log penyerangan
(simulasi)**: attack ID and type, the **real attacker** (the admin who launched it from the
Security Lab: email + user ID), the victim, start time, status and outcome (paid, not
paid, stopped, waiting for the victim).

* The real attacker is stored in `security_event_attackers`, a table with no grants and no
  policies for browser roles, so neither the Data API nor Realtime can expose it. Only
  `admin_attack_log()` reads it, after an admin check that logs denied calls.
* The gateway passes the Lab's `launched_by` (the admin verified at Lab sign-in) to
  `lab_record_attacker`, which stores it **only if it is an active admin**: the attacker
  cannot be spoofed. The first record is final; retries cannot rewrite it.
* The victim sees only **fictional** attacker indicators in the Security Center ("Jejak
  penyerang (fiktif)"): an alias such as `ATK-50BF`, an IP from the RFC 5737 documentation
  ranges (never a real machine), a device and a location. They are derived from the
  simulation ID, so they stay the same on every retry. The Lab shows the admin both: who
  launched it and what the victim sees.

### Logging real attack attempts (migration `0008`)

Real attempts to do something forbidden are recorded in `public.security_attempts` and
shown to admins under **Admin Dashboard → Percobaan mencurigakan**:

| What is attempted | Recorded as | Who is known |
|---|---|---|
| A signed-in user calls an `admin_*` function | `admin.function_denied` | User ID + email |
| A user opens, acknowledges or pays another user's incident | `event.other_user_access`, `event.other_user_acknowledge`, `ransom.other_user_payment` | User ID + email |
| A Papay account that is not an admin signs in to the Security Lab | `lab.signin_not_admin` | User ID + email |
| Sign-in to the Lab with an invalid Papay session | `lab.signin_invalid_session` | – |
| Unsigned, forged, expired or replayed gateway requests | `gateway.unsigned_request`, `gateway.forged_signature`, `gateway.stale_request`, `gateway.replayed_request` | – |

Every entry also stores the IP address and browser from the request headers, the time,
and a counter: repeats of the same thing from the same caller within the hour update one
row, so a flood cannot fill the table.

* **Why denials are now returned instead of raised:** an error rolls back everything the
  request wrote, including the log entry. The affected functions log first and then
  return `{"error": {"code": "forbidden", "message": ...}}`. The action is still refused.
  A plain mistake (an incident ID that does not exist at all) is not logged as an attack.
* **Limits:** an IP address can be hidden behind a VPN, Tor or a shared network, and a
  Papay account can be stolen, so the log is a lead, not proof of identity. Linking an IP
  to a person is only possible for the internet provider, at the request of the police.
  The system only records and refuses; it never "hacks back".
* **Privacy (UU PDP):** only request metadata that every web server sees is stored, only
  admins can read it, and entries are deleted after 90 days.

## 5. Lab API

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/health` | Public health check |
| `POST /api/v1/session`, `DELETE /api/v1/session`, `GET /api/v1/me` | Admin sign-in / out |
| `GET /api/v1/simulation-types` | Scenario catalogue |
| `GET /api/v1/targets?search=&eligible=1` | Target directory (from Papay) |
| `GET/POST /api/v1/simulations`, `GET /api/v1/simulations/<id>` | List, create, detail |
| `POST /api/v1/simulations/<id>/transition` `{"to": …}` | Start, detect, contain, resolve, stop |
| `POST /api/v1/simulations/<id>/deliveries/retry` | Retry failed deliveries now |
| `GET /api/v1/deliveries?status=failed` | Delivery log |
| `GET /api/v1/incidents`, `GET /api/v1/activity`, `GET /api/v1/stats` | Dashboards |
| `GET /api/v1/reports/simulations.json` / `.csv` | Reports |

Request security: loopback bind only, Host allow-list (DNS rebinding), Origin allow-list
(only the Security Lab frontend), admin session on every non-public endpoint, 300
requests/minute per client and 10 sign-in attempts/minute, 16 KB JSON bodies, unknown
fields rejected, `nosniff` / `no-store` / `DENY` / `default-src 'none'` headers, CSV
formula injection neutralised.

A static test fails the build if the service imports anything that could spawn
processes, open sockets, do file I/O beyond SQLite, delete files or encrypt data, or if
network code appears outside `papay_gateway.py`.

## 6. Running it

### Supabase side (once)

1. Apply migrations through `…0007_security_events.sql`.
2. Generate a secret (32+ random characters), for example:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

3. Store it as an Edge Function secret and deploy the gateway:

   ```bash
   npx supabase secrets set LAB_GATEWAY_SECRET=<the secret>
   ```

   ```bash
   npx supabase functions deploy security-lab-gateway --no-verify-jwt
   ```

4. Make at least one admin: `select private.set_user_role('you@example.com', 'admin');`

### Lab API (terminal 1)

```bash
cd lab-service
```

```bash
python -m venv .venv
```

Activate it (Windows: `.venv\Scripts\activate`; macOS/Linux: `source .venv/bin/activate`), then:

```bash
pip install -r requirements.txt
```

Set the environment (PowerShell shown; use `export` on macOS/Linux):

```powershell
$env:LAB_GATEWAY_URL = "https://YOUR_PROJECT_REF.supabase.co/functions/v1/security-lab-gateway"
```

```powershell
$env:LAB_GATEWAY_SECRET = "<the same secret>"
```

```bash
python run_lab.py
```

### Security Lab frontend (terminal 2)

`./scripts/generate-env.sh` writes `security-lab/config.js` from `.env` (or copy
`security-lab/config.example.js` by hand). Then:

```bash
python -m http.server 5600 --directory security-lab
```

Open <http://localhost:5600> and sign in with an admin account. In Papay's `.env` set
`ENABLE_SECURITY_LAB=true` (and `LAB_APP_URL` if the lab runs elsewhere) so admins see
the link.

| Variable | Where | Default | Purpose |
|---|---|---|---|
| `LAB_GATEWAY_URL` | lab-service | – (required) | Gateway Edge Function URL (https, or http on loopback) |
| `LAB_GATEWAY_SECRET` | lab-service + Supabase secret | – (required) | HMAC secret, 32+ chars, never in frontend code |
| `LAB_PORT` | lab-service | `5800` | API port |
| `LAB_ALLOWED_ORIGINS` | lab-service | `http://localhost:5600,http://127.0.0.1:5600` | Frontend origins |
| `LAB_BASE_DIR` | lab-service | `lab-service/` | Where `data/simulations.sqlite3` lives |
| `LAB_SYNC_INTERVAL` | lab-service | `15` | Seconds between delivery retries / payment read-back |

To reset lab data, stop the API and delete `lab-service/data/simulations.sqlite3`.
An older `lab-service/data/lab.sqlite3` or `lab-service/sandbox/` folder from the previous
ransomware lab is no longer used; you can delete it yourself.

## 7. Tests

| Suite | Command | Covers |
|---|---|---|
| Lab API (47) | `cd lab-service && python -m pytest` | Sign-in (admin, user, bad token, rate limit, sign-out), Host/Origin, body limits, targeting rules (admin, no consent, suspended, unknown, arrays/bulk), consent re-check at start, lifecycle order and stop, ransomware items, reports + CSV injection, gateway client signing against a local server, static safety guard, event delivery (start, status sync, failure + retry without duplicates, backoff, rejected after consent revocation), payment read-back |
| Gateway (14) | `node --test tests/gateway/gateway.test.mjs` | Signature, tampering, stale timestamp, replay, unknown actions, admin verification, one-UUID targets, event payload validation, no error leakage; shared HMAC vector with Python |
| Database (+29, +54) | `tests/run-sql-tests.sh` (`40_lab_gateway_tests.sql`, `50_security_events_tests.sql`) | Browser roles cannot call `lab_*`, eligibility reasons, audit entries, suspension/revocation, nonce replay; event ingest idempotency and conflict, RLS owner-only, acknowledge, virtual payment (debit once, ledger, insufficient balance, finished incident, other user), unique payment per incident |
| End-to-end (+19) | `cd tests/e2e && node run-e2e.mjs` | Real Flask API + real gateway.js + separate lab frontend: admin-only sign-in, eligible targets, UI-bypass attempts refused, full ransomware lifecycle, consent revoked in Papay blocks start, incidents/monitoring/CSV report, mobile layout, sign-out, delivery to Bob only (admin and Data API forgery refused), Bob pays a virtual ransom once and sees it in Riwayat, the Lab reads the payment back, the homepage pop-up (appears without refresh for the target only, shown once, offline queue, acknowledge persists, Pay Ransom updates the balance at once), the ransomware lock (cannot be dismissed, follows every page and refresh, "Jangan bayar" or paying unlocks, admin Stop unlocks automatically), the Security Center (own events only, acknowledge, mobile), and the only wallet changes are those virtual payments |

## 8. Known limitations

See [SETUP.md §8](SETUP.md#8-known-limitations): the Realtime path and the Deno wrapper
of the gateway are not exercised by the automated tests (the polling fallback and
`gateway.js` are), and lab admin sessions are in memory.
