# Papay Security Lab

An educational, **harmless** ransomware-behaviour simulation built into Papay for an
academic cybersecurity project. It walks through the lifecycle of a ransomware
incident (discovery, simulated encryption, detection, notification, recovery and
reporting) using only generated, synthetic data.

> **What it is not.** The lab contains no operational malware. It performs no real
> encryption, deletion, persistence, propagation, evasion, credential access or
> data exfiltration, and it never touches files outside its own sandbox folder.
> The "ransom notice" and "payment" are fictional records shown only inside the lab UI.

## 1. Architecture

```
Browser (Papay, localhost:5500)                 Lab service (Flask, 127.0.0.1:5800)
┌────────────────────────────────┐              ┌──────────────────────────────────────┐
│ Papay pages      wallet.js ────┼── HTTPS ───▶ Supabase (real Papay data, unchanged)   │
│ Security Lab     js/lab/*.js ──┼── loopback ─▶ api/        token, Host/Origin, limits │
│ (6 pages, same shell/sidebar)  │   only      │ simulation_engine/  lifecycle         │
└────────────────────────────────┘              │ synthetic_data/ file_monitor/         │
                                                │ incident_manager/ notification_manager│
                                                │ mock_payment/ recovery_manager/       │
                                                │ reporting/                            │
                                                │ SQLite: lab-service/data/lab.sqlite3  │
                                                │ Files:  lab-service/sandbox/<session>/│
                                                └──────────────────────────────────────┘
```

* **Frontend:** six pages under `pages/lab-*.html`, modules in `js/lab/`, dark theme
  scoped to `<body class="lab">` in `css/lab.css`. Pages are lazy-loaded through the
  existing router and appear as a "Security Lab" group in the existing sidebar.
* **Backend:** `lab-service/`, a Python 3.10+ Flask app. The engine's only dependency
  is Flask; pytest is used for the tests.
* **Data:** local SQLite plus a sandbox folder of generated files. The lab has **no
  Supabase credentials** and no code path to Papay's wallet. Lab JS never imports
  `wallet.js`, and an e2e test asserts the wallet balance and ledger are unchanged.

### Modules

| Module | Responsibility |
|---|---|
| `initial_access` | Narrative entry scenarios (phishing attachment, malicious download, compromised credentials, unpatched service) with red flags, missed detections and controls |
| `ransom_demand` | Simulated ransom demand, pay / decline decision, instructor-chosen attacker response, "decryptor" outcomes |
| `synthetic_data` | Deterministic (seeded) fictional invoices, payroll, bank statements, tax reports, expense claims, contracts; each file carries a "SYNTHETIC TEST DATA" notice |
| `simulation_engine` | Session state machine; each step runs in one SQLite transaction |
| `file_monitor` | SHA-256 baseline comparison, integrity records, detection heuristics |
| `incident_manager` | Event timeline, incidents (severity, status) |
| `notification_manager` | In-app alerts and the clearly labelled simulated ransom notice |
| `mock_payment` | Fictional payments: `pending`, then `confirmed` or `failed` (LAB credits) |
| `recovery_manager` | Backups, backup verification, restore, original vs restored hashes |
| `reporting` | Overview stats, session reports, JSON + CSV exports |
| `api` | `/api/v1` HTTP endpoints with strict validation |

## 2. Simulation lifecycle

| # | Step | What happens (inside `sandbox/<session_id>/` only) |
|---|---|---|
| 1 | Generate | 5–200 synthetic documents created; SHA-256 baseline recorded |
| – | Backup (optional) | Allowed after Generate and before the attack; copies files and records hashes |
| 2 | Initial access | Timeline narrative of how the fictional attacker got in (scenario chosen per session). Events only: nothing is sent, downloaded, executed or logged into |
| 3 | Discovery | Enumerates the session **manifest** (database list) and logs each file |
| 4 | Analysis | Classifies documents by metadata into low / medium / high sensitivity |
| 5 | Simulated encryption | Replaces each manifest file with a **plain-text training marker** and sets status `locked`. No cryptography is used |
| 6 | Detection | File integrity scan: hash mismatches, lock-marker detection, mass-modification heuristic (≥30% of files) |
| 7 | Notification | Opens an incident, raises an alert, a fictional ransom notice and a **ransom demand pop-up** (see section 2a) |
| 8 | Recovery | Verifies the backup, restores files not already recovered, compares restored and original SHA-256. Without a backup the remaining files are reported `unrecoverable` |

Steps can't be skipped or repeated (HTTP 409), and a step that fails rolls back.

### 2a. Ransom demand: pay or don't pay

After Notification, a pop-up labelled **Training simulation** shows the demand
(25,000 per affected file, minimum 50,000, maximum 5,000,000, Papay's QRIS
limit), a fictional 72-hour deadline, and three choices:

* **Don't pay**: records the decision and opens the Recovery Center.
* **Pay**: depends on `LAB_REAL_PAYMENT` (see below).
* **What should a defender do?**: the response checklist.

Closing the pop-up postpones the decision for that browser tab; the Incidents
page keeps an **Open demand** button.

What happens after paying is chosen by the **instructor** when creating the session:

| Attacker response | Result |
|---|---|
| Decryptor works | All locked files come back, verified by SHA-256 |
| Partial decryption | 60% of locked files come back; the rest need backups |
| No response | Nothing comes back |
| Re-extortion | A second demand at twice the amount; paying it yields a partial decryptor |
| Random | One of the above, picked from the seed and hidden until payment |

The "decryptor" rebuilds originals from the session seed (the generator is
deterministic), so no decryption exists anywhere; hashes prove which files returned.

**Payment modes**

| `LAB_REAL_PAYMENT` | Pay button does | Papay wallet |
|---|---|---|
| `false` (default) | Pays with fictional LAB credits inside the lab | Untouched |
| `true` | Opens **Papay's own QRIS page** for the training merchant *Papay Security Lab (Training)* with the amount fixed. Papay's success page offers **Kembali ke Security Lab**, which records the payment and shows the attacker's response | Balance is debited; the transaction appears in Riwayat as "Simulasi tebusan (training)" and can be **refunded once** from its detail sheet |

Real-payment mode needs migration `20261129000004_security_lab_training_payments.sql`
(run it in the Supabase SQL editor after the first three). It adds the training
merchant, labels its payments, and adds `refund_training_payment()`, which only
refunds the caller's own training payments, once (enforced by a unique index).

**Known limitation:** the lab service deliberately has no Supabase access, so it
cannot verify Papay payments. It records the Papay transaction code reported by
the browser and marks the payment **"reported by browser, not verified"** in
the UI and reports. A code can only be used once.

### Safety guardrails
* **Path jail** (`sandbox.py`): strict filename pattern, resolved paths must stay inside
  the session folder, symlinks refused anywhere on the path, `O_NOFOLLOW` on open.
* **Manifest-only:** the engine only touches files listed in the database for that
  session; stray files in the sandbox are ignored (covered by a test).
* **No dangerous imports:** a static test fails the build if the package imports
  networking, subprocess or cryptography modules, or references Supabase credentials.
* **Caps:** at most 200 documents per session, 64 KB per document, 100 sessions.

## 3. Local API security

| Control | Implementation |
|---|---|
| Loopback only | Binding to any non-loopback host is refused at startup (exit code 2) |
| Host allow-list | `Host` must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` (blocks DNS rebinding) |
| Origin allow-list | CORS only for Papay's local origins (`LAB_ALLOWED_ORIGINS`, loopback values only) |
| Pairing | Service prints an 8-character code; `POST /pair` exchanges it for a random bearer token (in memory, 8 h). 5 wrong codes locks pairing for 60 s |
| Validation | Unknown fields rejected; strict types, ranges, patterns; 16 KB body limit; JSON only |
| Rate limiting | 300 requests per minute per client |
| Response hardening | `nosniff`, `no-store`, `X-Frame-Options: DENY`, `default-src 'none'` CSP |
| CSV exports | Formula-injection neutralised (cells starting with `= + - @` are prefixed) |

## 4. Running it

**1. Start the lab service** (from the `papay` folder):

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

```bash
python run_lab.py
```

Keep the terminal open and note the **pairing code** it prints.

**2. Enable the lab in Papay.** In `.env`:

```
ENABLE_SECURITY_LAB=true
LAB_API_URL=http://127.0.0.1:5800
# optional: pay ransom demands through Papay's real payment page (needs migration 0004)
LAB_REAL_PAYMENT=true
```

Then regenerate `js/env.js`:

```bash
./scripts/generate-env.sh
```

Without bash, add `ENABLE_SECURITY_LAB: true`, `LAB_API_URL: "http://127.0.0.1:5800"` and
(optionally) `LAB_REAL_PAYMENT: true` to `js/env.js` by hand.

**3. Open Papay** on `http://localhost:5500` (or `http://127.0.0.1:5500`), log in, and
choose **Security Lab → Overview** in the sidebar (on mobile: **Profil → Pengaturan →
Papay Security Lab**). Enter the pairing code once per browser tab.

If you serve Papay on another port, start the service with
`LAB_ALLOWED_ORIGINS=http://localhost:<port>`.

| Variable | Default | Purpose |
|---|---|---|
| `LAB_PORT` | `5800` | Service port |
| `LAB_ALLOWED_ORIGINS` | `http://localhost:5500,http://127.0.0.1:5500` | Papay origins allowed to call the API |
| `LAB_PAIRING_CODE` | random | Fix the code (handy for demos and tests) |
| `LAB_BASE_DIR` | `lab-service/` | Where `data/` and `sandbox/` are created |

To reset all lab data, stop the service and delete `lab-service/data/` and
`lab-service/sandbox/`.

## 5. Suggested classroom walkthrough
1. **Overview:** create "Finance team exercise" (24 documents, entry *Phishing email attachment*,
   attacker response *Partial decryption*), run **Generate**, then **Create backup**.
2. Run **Initial access** and open **Incidents** to discuss the red flags and missed detections.
3. Run **Discovery**, **Analysis** and **Simulated encryption**; watch the timeline.
4. **File Monitoring:** run an integrity scan and open a document preview to see the marker.
5. Run **Detection** and **Notification**: the ransom demand pops up. Let the class decide.
6. If you pay: follow Papay's payment page, return to the lab, and see that only part of the files came back.
7. **Recovery Center:** verify the backup and restore the rest; compare hashes and "Restored by" sources.
8. Repeat with *No response* or *Re-extortion* and **without** a backup to show the worst case.
9. **Security Reports:** compare **Pay vs restore**, export JSON/CSV, then refund the training payment from **Riwayat**.

## 6. Tests

| Suite | Command | Covers |
|---|---|---|
| Database (60 + 15 checks) | `tests/run-sql-tests.sh` | Wallet RLS/RPC suite plus training payments: labelling, refund once, idempotency, cross-user refund blocked, unique index, ledger |
| Lab service (67 tests) | `cd lab-service && python -m pytest` | Host/Origin/token/pairing lockout, loopback-only config, body limits, path jail and symlinks, manifest-only impact, lifecycle order, backup tamper detection, partial recovery, no-backup recovery, payments, reports, CSV injection, static import guard, every initial-access scenario, every attacker response, Papay/LAB payment channels, decline rules, database upgrade |
| End-to-end (41 journeys) | `cd tests/e2e && LAB_PYTHON=<python with Flask> PGHOST=... node run-e2e.mjs` | All 27 original Papay journeys plus 14 lab journeys, including ransom pop-up, payment on Papay's real QRIS page, return to the lab, partial decryptor, backup recovery, Pay vs restore report, refund in Riwayat, and a final check that the wallet balance is back where it started with only the training payment and its refund recorded |
