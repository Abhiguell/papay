"""SQLite storage for Security Lab records.

Everything here is a synthetic, status-only record: simulations, their
lifecycle timestamps, the fictional "affected documents" of a ransomware
simulation (names and statuses only, no files) and the activity log. The
database is completely separate from Papay's Supabase database.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS simulations (
  id                TEXT PRIMARY KEY,              -- SIM-2026-001; also the incident ID
  year              INTEGER NOT NULL,
  seq               INTEGER NOT NULL,
  simulation_type   TEXT NOT NULL,
  title             TEXT NOT NULL,
  severity          TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  status            TEXT NOT NULL CHECK (status IN ('created', 'running', 'detected', 'contained', 'resolved', 'stopped')),
  environment       TEXT NOT NULL DEFAULT 'Controlled Simulation',
  target_user_id    TEXT NOT NULL,
  target_name       TEXT NOT NULL,
  target_email      TEXT NOT NULL,
  created_by_id     TEXT NOT NULL,
  created_by_email  TEXT NOT NULL,
  note              TEXT,
  ransom_amount     INTEGER CHECK (ransom_amount IS NULL OR ransom_amount > 0),
  payment_status    TEXT CHECK (payment_status IS NULL OR payment_status IN ('unpaid', 'paid', 'declined')),
  delivery_status   TEXT NOT NULL DEFAULT 'not_sent'
                    CHECK (delivery_status IN ('not_sent', 'pending', 'delivered', 'failed', 'rejected')),
  paid_at           TEXT,
  created_at        TEXT NOT NULL,
  started_at        TEXT,
  detected_at       TEXT,
  contained_at      TEXT,
  resolved_at       TEXT,
  stopped_at        TEXT,
  updated_at        TEXT NOT NULL,
  UNIQUE (year, seq)
);
CREATE INDEX IF NOT EXISTS simulations_status_idx ON simulations (status);
CREATE INDEX IF NOT EXISTS simulations_target_idx ON simulations (target_user_id);

-- Fictional documents "affected" by a ransomware simulation. Names and
-- statuses only: no file is ever created, read, changed or deleted.
CREATE TABLE IF NOT EXISTS affected_items (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  simulation_id  TEXT NOT NULL REFERENCES simulations(id) ON DELETE CASCADE,
  position       INTEGER NOT NULL,
  name           TEXT NOT NULL,
  kind           TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN ('unaffected', 'encrypted_simulated', 'recovered')),
  recovered_by   TEXT CHECK (recovered_by IS NULL OR recovered_by IN ('incident_response', 'ransom_payment')),
  updated_at     TEXT NOT NULL,
  UNIQUE (simulation_id, position)
);

-- Outbox of events for Papay. One row per (simulation, kind): 'create' delivers
-- the security event; 'status:<x>' syncs a later lifecycle step. Retries reuse
-- the same row, and Papay is idempotent per incident ID, so a retry can never
-- create a duplicate incident.
CREATE TABLE IF NOT EXISTS event_deliveries (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  simulation_id    TEXT NOT NULL REFERENCES simulations(id) ON DELETE CASCADE,
  kind             TEXT NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed', 'rejected')),
  attempts         INTEGER NOT NULL DEFAULT 0,
  last_error       TEXT,
  next_attempt_at  TEXT NOT NULL,
  delivered_at     TEXT,
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL,
  UNIQUE (simulation_id, kind)
);
CREATE INDEX IF NOT EXISTS deliveries_due_idx ON event_deliveries (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS activity_log (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  simulation_id  TEXT REFERENCES simulations(id) ON DELETE CASCADE,
  actor          TEXT NOT NULL,
  action         TEXT NOT NULL,
  severity       TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
  message        TEXT NOT NULL,
  details        TEXT NOT NULL DEFAULT '{}',
  created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_sim_idx ON activity_log (simulation_id, id);
CREATE INDEX IF NOT EXISTS activity_created_idx ON activity_log (id DESC);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Storage:
    """Thin, thread-safe wrapper around one SQLite file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._depth = 0
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        # Columns added after the first release of this schema.
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(simulations)")}
        if "paid_at" not in cols:
            self._conn.execute("ALTER TABLE simulations ADD COLUMN paid_at TEXT")

    def transaction(self):
        """Re-entrant transaction: nested calls join the outermost one, which
        commits on success or rolls everything back on any exception."""
        storage = self

        class _Tx:
            def __enter__(self):
                storage._lock.acquire()
                if storage._depth == 0:
                    storage._conn.execute("BEGIN IMMEDIATE")
                storage._depth += 1
                return storage

            def __exit__(self, exc_type, exc, tb):
                try:
                    storage._depth -= 1
                    if storage._depth == 0:
                        storage._conn.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    storage._lock.release()
                return False

        return _Tx()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    def all(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return [_row(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        with self._lock:
            r = self._conn.execute(sql, tuple(params)).fetchone()
            return _row(r) if r else None

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        with self._lock:
            r = self._conn.execute(sql, tuple(params)).fetchone()
            return r[0] if r else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _row(r: sqlite3.Row) -> dict:
    out = dict(r)
    if isinstance(out.get("details"), str):
        try:
            out["details"] = json.loads(out["details"])
        except ValueError:
            out["details"] = {}
    return out
