# Papay — Digital Wallet

*Bayar lebih mudah, hidup lebih praktis.*

Papay is a full-stack digital wallet web app: email authentication, a wallet with
top up / withdraw, transfers between Papay users, QRIS payments with a camera
scanner, transaction history with filters, notifications, profile and settings.

Papay has two account roles (`admin`, `user`). Admins get an Admin Dashboard and a link
to the **Papay Security Lab**, a separate admin app (`security-lab/` + Flask API in
`lab-service/`) for controlled, status-only security simulations against users who opted
in. It never touches files, devices or money and has no database credentials: see
**[docs/SECURITY_LAB.md](docs/SECURITY_LAB.md)**. When a simulation targets a user who
opted in, an automatic **SECURITY ALERT** pop-up appears on their Papay homepage and the
incident is kept in their **Security Center**. To run everything together, follow
**[docs/SETUP.md](docs/SETUP.md)**.

> **Simulation only.** Papay never moves real money. Top ups, withdrawals, transfers
> and QRIS payments are simulated, but they are processed with the same care as a
> real ledger (atomic, idempotent, never negative).

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, vanilla JavaScript (ES modules, no build step) |
| Auth | Supabase Auth (email + password, password reset, optional Google) |
| Database | Supabase PostgreSQL with Row Level Security |
| Money operations | PostgreSQL `SECURITY DEFINER` functions (RPC), optional Edge Function gateway |
| Icons | Lucide SVG icons inlined in `js/icons.js` (no emoji, no icon font) |
| Font | Plus Jakarta Sans |

---

## 1. Project structure

```
papay/
├── index.html                  Welcome screen
├── pages/
│   ├── login.html  register.html  forgot-password.html  reset-password.html
│   ├── dashboard.html          Greeting, balance card, quick actions, promo, recent transactions
│   ├── wallet.html             Balance, top up, withdraw, 30-day in/out, balance history
│   ├── history.html            Search, category + date filters, detail sheet, pagination
│   ├── payment.html            Payment methods hub + saved methods (add / delete)
│   ├── scan.html               QRIS scanner (camera, gallery upload, demo merchants)
│   ├── topup.html              E-Wallet / Bank Transfer / Virtual Account top up
│   ├── transfer.html           Send money to another Papay user
│   ├── success.html            Transaction success receipt
│   ├── profile.html            Profile editing
│   ├── settings.html           Security, notifications, payment methods, FAQ, about, logout
│   ├── notifications.html      Notification inbox
│   ├── security-center.html    The user's security events (simulations) and incident details
│   └── admin.html              Admin Dashboard (admins only; data from admin_* RPCs)
├── css/   style.css (tokens + shell)  components.css  auth.css  dashboard.css  admin.css  security.css
├── js/
│   ├── supabase.js             Supabase client (anon key only) + error messages
│   ├── auth.js                 Login, register, reset, guards, logout
│   ├── app.js                  Page router + dashboard, profile, settings, notifications
│   ├── wallet.js               Wallet queries, walletOperation() (RPC / Edge), wallet page
│   ├── transactions.js         History, detail sheet, success page
│   ├── payments.js             QRIS, top up, transfer, payment methods
│   ├── ui.js  icons.js         Formatting, sheets, toasts, app shell, Lucide icons
│   ├── access.js  admin.js     Role lookup (UI only) and the Admin Dashboard
│   ├── security-events.js      Security event queries/RPCs shared by pop-up and Security Center
│   ├── security-alerts.js      Homepage SECURITY ALERT pop-up (Realtime + polling, queue, ransom note)
│   ├── security-center.js      Security Center list + incident detail
│   └── env.example.js          Template for js/env.js (generated, git-ignored)
├── assets/                     Logo, favicon, illustrations (SVG)
├── supabase/
│   ├── migrations/             Schema, RLS policies, financial functions
│   ├── functions/wallet-operations/index.ts   Optional Edge Function gateway
│   ├── functions/security-lab-gateway/        HMAC-signed gateway for the Security Lab API
│   ├── demo_seed.sql           Gives demo accounts a starting balance
│   └── config.toml
├── security-lab/               Security Lab frontend (separate app, :5600)
├── lab-service/                Security Lab API: Flask + SQLite, status-only engine, pytest suite
├── docs/SETUP.md               End-to-end setup: env, migrations, Supabase, RLS, processes, workflow, tests
├── docs/SECURITY_LAB.md        Lab architecture, safety model, event integration, tests
├── scripts/
│   ├── generate-env.sh         .env  ->  js/env.js
│   └── build-pages.py          Regenerates pages/*.html from one template (optional)
└── tests/
    ├── run-sql-tests.sh        Database tests (RLS, RPCs, concurrency)
    ├── sql/
    └── e2e/                    Browser tests (Playwright)
```

---

## 2. Supabase project setup

1. Create a project at <https://supabase.com/dashboard> (any region; the free tier is fine).
2. **Project Settings → API**: copy the **Project URL** and the **anon / publishable** key.
   Never copy the `service_role` / secret key into this app.
3. **Authentication → Providers → Email**: enable it.
   For quick local testing you may turn **Confirm email** off; with it on, users must click
   the confirmation link before logging in (the app tells them so).
4. **Authentication → URL Configuration**:
   - Site URL: `http://localhost:5500`
   - Redirect URLs: `http://localhost:5500/pages/dashboard.html` and
     `http://localhost:5500/pages/reset-password.html` (add your production domain later).
5. *(Optional)* **Authentication → Providers → Google**: add your Google OAuth client to
   enable the "Continue with Google" button.

## 3. Database migrations

The three files in `supabase/migrations/` must run in order:

| File | Contents |
|---|---|
| `…0001_papay_schema.sql` | Tables, constraints, indexes, signup trigger (profile + wallet + welcome notification), demo merchants |
| `…0002_papay_rls.sql` | Row Level Security policies and minimal table grants |
| `…0003_papay_wallet_functions.sql` | `topup_wallet`, `withdraw_wallet`, `transfer_funds`, `pay_qris`, `find_recipient`, `mark_all_notifications_read` |
| `…0004_security_lab_training_payments.sql` | *Optional, for the Security Lab's real-payment mode:* training merchant, labelled training payments, `refund_training_payment` |
| `…0005_papay_roles_consent.sql` | Account `role` (`admin`/`user`), `account_status`, simulation consent, `audit_log`, admin read-only functions (`admin_overview`, `admin_list_users`, `admin_recent_audit`), `set_simulation_consent`. Add-only: existing users become active `user`s without consent |
| `…0006_security_lab_gateway.sql` | Functions for the Security Lab gateway (`lab_get_admin`, `lab_list_targets`, `lab_check_target`, nonce replay protection), executable by `service_role` only |
| `…0007_security_events.sql` | `security_events` (RLS owner-only, Realtime), gateway ingest/status functions, `acknowledge_security_event`, `mark_security_event_displayed`, `pay_simulation_ransom` (virtual, atomic, once per incident); adds nullable `transactions.incident_id` and status `completed_simulation` |
| `…0008_security_attempts.sql` | `security_attempts`: denied/suspicious attempts with user ID and email (when signed in), IP, browser, time, action and count; `admin_security_attempts` for the Admin Dashboard; 90-day retention. Admin functions and "someone else's incident" denials now return `{error: forbidden}` so the log survives |
| `…0009_attack_log.sql` | Attack log of simulations: `security_event_attackers` (the admin who launched each attack; no browser access), `attacker_indicators` on `security_events` (fictional trace for the victim), `lab_record_attacker` (service_role, admins only can be recorded), `admin_attack_log` |

**Option A: Supabase CLI**

```bash
npx supabase login
```

```bash
npx supabase link --project-ref YOUR_PROJECT_REF
```

```bash
npx supabase db push
```

**Option B: SQL editor.** Open **SQL Editor** in the dashboard, then paste and run each
migration file in order.

## 4. Environment configuration

```bash
cp .env.example .env
```

Edit `.env`:

```
SUPABASE_URL=https://YOUR_PROJECT_REF.supabase.co
SUPABASE_ANON_KEY=your-anon-or-publishable-key
USE_EDGE_FUNCTIONS=false
ENABLE_SECURITY_LAB=false
LAB_APP_URL=http://localhost:5600
```

Generate the browser config (`js/env.js`, git-ignored):

```bash
./scripts/generate-env.sh
```

The script refuses keys that look like a `service_role` / secret key. On Windows without
bash, copy `js/env.example.js` to `js/env.js` and fill in the two values by hand.

### Optional: Edge Function gateway

All money operations are already atomic PostgreSQL functions. If you prefer to route them
through an Edge Function (for logging, rate limiting, etc.):

```bash
npx supabase functions deploy wallet-operations
```

Then set `USE_EDGE_FUNCTIONS=true` in `.env` and re-run `./scripts/generate-env.sh`.
The function verifies the user's JWT and calls the same RPCs **as that user**, so it
needs no `service_role` key.

## 5. Local development

The app is static files, so any static server works. From the `papay/` folder:

```bash
python3 -m http.server 5500
```

Open <http://localhost:5500>. (The camera scanner needs `localhost` or HTTPS.)

Pages share one template; if you change the header or shell, you can regenerate all
pages with `python3 scripts/build-pages.py`. Editing the HTML files directly also works.

## 6. Demo accounts

1. Open the app and register these accounts (or create them in **Authentication → Users →
   Add user** with "Auto Confirm User" ticked):

   | Email | Password | Role in demo |
   |---|---|---|
   | `demo@papay.id` | `Demo12345` | Main demo user |
   | `rina@papay.id` | `Demo12345` | Transfer recipient |

2. Give them starting balances: run `supabase/demo_seed.sql` in the SQL editor.
   It calls `private.dev_credit_wallet(...)`, which the frontend cannot reach.
3. Log in as `demo@papay.id`. You should see **Rp 250.000**.

### Admin accounts and roles

Every account starts as a `user`. Roles can only be changed by the database owner,
never from the app. To make an admin, run this in the SQL editor after the account exists:

```sql
select private.set_user_role('you@example.com', 'admin');
```

Admins see **Admin Dashboard** in the sidebar (and under **Pengaturan** on mobile). It shows
aggregate counts, a searchable user directory (name, email, ID, role, status, consent,
dates) and the security audit log. Admins get **no** access to other users' balances,
transactions, payment methods or notifications: those tables keep their own-rows-only RLS,
and the admin data comes only from `admin_*` functions that check the role in the database.
An admin account cannot opt into simulations.

Users opt in or out of controlled security simulations under **Pengaturan → Simulasi
Keamanan** (`set_simulation_consent`). Revoking makes them ineligible immediately.

### Demo QRIS merchants

Demo QR codes use the payload `PAPAY:QRIS:<MERCHANT_CODE>` or, for a fixed amount,
`PAPAY:QRIS:<MERCHANT_CODE>:<AMOUNT>`. Seeded merchants: `KOPISENJA`, `WARUNGNUS`,
`MINIKITA`, `APOTEKSHT`, `ELEKMAJU`, `BUKUPINTAR`.

On the scanner, **QR Demo** lists them. Tap **Bayar** to simulate a scan, or tap the QR
icon to show a real QR you can scan from a second device. **Galeri** decodes a QR image
file. Third-party QRIS codes are not supported in simulation mode.

## 7. Security model

| What the browser can do | How it is enforced |
|---|---|
| Read only its own profile, wallet, transactions, notifications, top-up and transfer requests | RLS policies using `auth.uid()` |
| Edit only `full_name`, `phone` and notification preferences on its profile | Column-level `GRANT UPDATE` + RLS |
| Add / delete its own payment methods (cards: last 4 digits only) | RLS + check constraints |
| Mark its own notifications read / delete them | Column-level grant + RLS |
| **Never** insert/update wallets, transactions, top-up or transfer rows | No grants and no write policies; only `SECURITY DEFINER` RPCs write them |

Each financial function:

1. requires an authenticated user (`auth.uid()`);
2. validates the amount (whole Rupiah, min/max per operation);
3. locks the wallet row(s) `FOR UPDATE` (transfers lock both wallets in id order to avoid deadlocks);
4. checks the balance, so it can never go negative (plus a `CHECK (balance >= 0)` constraint);
5. is idempotent: the client sends a unique key, and a retry returns the original result instead of charging twice;
6. runs as one transaction, so any error rolls back every change;
7. writes a ledger row with `balance_after` for every movement, plus a notification.

Amounts are `NUMERIC(18,2)` in the database and are sent from the browser as digit
strings, so no floating-point arithmetic touches money.

| Operation | Minimum | Maximum |
|---|---|---|
| Top up | Rp 10.000 | Rp 10.000.000 |
| Withdraw | Rp 10.000 | Rp 10.000.000 |
| Transfer | Rp 1.000 | Rp 25.000.000 |
| QRIS payment | Rp 1.000 | Rp 5.000.000 |
| Wallet balance | – | Rp 100.000.000 |

Every page ships a Content-Security-Policy `<meta>` tag. When you deploy, also set
`frame-ancestors 'none'` (or `X-Frame-Options: DENY`) as an HTTP header on your host,
because browsers ignore that directive in `<meta>`. If you use a custom Supabase domain,
add it to `connect-src` in `scripts/build-pages.py` and regenerate the pages.

## 8. Testing

### Database tests (RLS, functions, concurrency)

These need a local PostgreSQL 15+ server. They create a throwaway database, load a small
stand-in for Supabase's `auth` schema and roles (`tests/sql/00_supabase_stub.sql`), apply
the real migrations, and then run 262 assertions (7 files) plus a concurrency test:

```bash
PGHOST=localhost PGPORT=5432 PGUSER=postgres tests/run-sql-tests.sh
```

Covered: signup trigger, anon access denied, cross-user isolation, direct balance
updates and forged transactions rejected, amount validation, insufficient funds,
idempotent replays, transfers (including self-transfer and unknown recipient), payment
method ownership, notification permissions, ledger-equals-balance, and 10 parallel
payments against a balance that only covers 3 (exactly 3 must succeed).
`tests/sql/30_roles_admin_tests.sql` adds the role checks: no self-escalation, consent only
through the RPC, eligibility rules (opted-in, active, `user` role only), admin functions
refused to users and anon, admins limited to their own financial rows, and audit entries.

### Browser end-to-end tests

```bash
cd tests/e2e
```

```bash
npm install
```

```bash
PGHOST=localhost PGPORT=5432 node run-e2e.mjs
```

The suite needs only a PostgreSQL server (migrations are loaded with the `pg` driver, no
`psql`). Set `PW_CHANNEL=msedge` (or `chrome`) to drive an installed browser instead of
Playwright's bundled Chromium, and `LAB_PYTHON` to a Python that has Flask installed.

This drives Chromium (Playwright) with the real `supabase-js` client against
`tests/e2e/mock-supabase.mjs`, a **test-only** stand-in for Supabase's Auth and REST APIs.
It runs every request inside PostgreSQL as the `authenticated` role with JWT claims set,
so RLS and the RPC functions are enforced by the real database. Node is used only for
tests; the app itself has no Node dependency. Screenshots go to `tests/screenshots/`.

Covered journeys (53; the first 27 are the original wallet journeys, the rest cover roles, the Admin Dashboard, the Security Lab, event delivery, the pop-up, the Security Center and the virtual ransom payment; see docs/SECURITY_LAB.md): welcome, auth guard redirect, login validation and password toggle,
wrong-password message, register validation, register two users, duplicate email,
top up, dashboard balance and hide/show, QRIS demo payment, QRIS from an uploaded QR
image, transfer validation (self, unknown, insufficient), transfer, withdraw, history
search/category/date filters and detail sheet, payment methods add/delete, profile edit,
notification preferences, FAQ, notifications mark-all-read, password change and re-login,
recipient's view, forgot password, desktop sidebar layout, no horizontal overflow at
360px, ledger integrity, and no console errors.

### Manual checklist against a real Supabase project

- Register → confirmation email (if enabled) → login → dashboard shows Rp 0.
- Top up → success page → balance updated; notification bell shows a badge.
- Two browsers / accounts: transfer from A to B; B sees the incoming transaction.
- Scan QRIS with the phone camera using a QR shown from another device (QR Demo → QR icon).
- Forgot password → email link → set new password → logged in.
- In the SQL editor, `select * from public.wallets;` while logged in as a user via the API
  returns only that user's wallet (RLS).
