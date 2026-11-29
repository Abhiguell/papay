"""SQLite storage for Security Lab records.

All lab data lives in a local SQLite file, completely separate from Papay's
Supabase database, so synthetic records can never mix with real wallets.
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

CREATE TABLE IF NOT EXISTS security_sessions (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  seed            INTEGER NOT NULL,
  document_count  INTEGER NOT NULL,
  state           TEXT NOT NULL,
  has_backup      INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  completed_at    TEXT
);

CREATE TABLE IF NOT EXISTS synthetic_documents (
  id               TEXT PRIMARY KEY,
  session_id       TEXT NOT NULL REFERENCES security_sessions(id) ON DELETE CASCADE,
  filename         TEXT NOT NULL,
  doc_type         TEXT NOT NULL,
  title            TEXT NOT NULL,
  size_bytes       INTEGER NOT NULL,
  sensitivity      TEXT,
  original_sha256  TEXT NOT NULL,
  current_sha256   TEXT NOT NULL,
  status           TEXT NOT NULL,
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL,
  UNIQUE (session_id, filename)
);

CREATE TABLE IF NOT EXISTS security_events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id   TEXT REFERENCES security_sessions(id) ON DELETE CASCADE,
  stage        TEXT NOT NULL,
  event_type   TEXT NOT NULL,
  severity     TEXT NOT NULL,
  message      TEXT NOT NULL,
  document_id  TEXT,
  details      TEXT NOT NULL DEFAULT '{}',
  created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS security_events_session_idx ON security_events (session_id, id);

CREATE TABLE IF NOT EXISTS file_integrity_records (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id       TEXT NOT NULL REFERENCES security_sessions(id) ON DELETE CASCADE,
  scan_id          TEXT NOT NULL,
  document_id      TEXT NOT NULL REFERENCES synthetic_documents(id) ON DELETE CASCADE,
  expected_sha256  TEXT NOT NULL,
  observed_sha256  TEXT,
  result           TEXT NOT NULL,
  created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS fim_session_idx ON file_integrity_records (session_id, scan_id);

CREATE TABLE IF NOT EXISTS incidents (
  id              TEXT PRIMARY KEY,
  session_id      TEXT NOT NULL REFERENCES security_sessions(id) ON DELETE CASCADE,
  title           TEXT NOT NULL,
  severity        TEXT NOT NULL,
  status          TEXT NOT NULL,
  affected_files  INTEGER NOT NULL,
  summary         TEXT NOT NULL,
  opened_at       TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  resolved_at     TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
  id          TEXT PRIMARY KEY,
  session_id  TEXT REFERENCES security_sessions(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  details     TEXT NOT NULL DEFAULT '{}',
  is_read     INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backups (
  id                   TEXT PRIMARY KEY,
  session_id           TEXT NOT NULL REFERENCES security_sessions(id) ON DELETE CASCADE,
  file_count           INTEGER NOT NULL,
  total_bytes          INTEGER NOT NULL,
  verification_status  TEXT NOT NULL DEFAULT 'unverified',
  verified_at          TEXT,
  created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_files (
  backup_id    TEXT NOT NULL REFERENCES backups(id) ON DELETE CASCADE,
  document_id  TEXT NOT NULL REFERENCES synthetic_documents(id) ON DELETE CASCADE,
  filename     TEXT NOT NULL,
  sha256       TEXT NOT NULL,
  PRIMARY KEY (backup_id, document_id)
);

CREATE TABLE IF NOT EXISTS recovery_records (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id       TEXT NOT NULL REFERENCES security_sessions(id) ON DELETE CASCADE,
  backup_id        TEXT,
  document_id      TEXT NOT NULL REFERENCES synthetic_documents(id) ON DELETE CASCADE,
  original_sha256  TEXT NOT NULL,
  restored_sha256  TEXT,
  result           TEXT NOT NULL,
  created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mock_payment_records (
  reference   TEXT PRIMARY KEY,
  session_id  TEXT REFERENCES security_sessions(id) ON DELETE SET NULL,
  recipient   TEXT NOT NULL,
  amount      INTEGER NOT NULL CHECK (amount > 0),
  currency    TEXT NOT NULL DEFAULT 'LAB',
  note        TEXT,
  status      TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'failed')),
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Storage:
    """Thin, thread-safe wrapper around one SQLite file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)

    # -- transactions --------------------------------------------------------
    def transaction(self):
        storage = self

        class _Tx:
            def __enter__(self):
                storage._lock.acquire()
                storage._conn.execute("BEGIN IMMEDIATE")
                return storage

            def __exit__(self, exc_type, exc, tb):
                try:
                    storage._conn.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    storage._lock.release()
                return False

        return _Tx()

    # -- queries ---------------------------------------------------------------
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
    for key in ("details",):
        if key in out and isinstance(out[key], str):
            try:
                out[key] = json.loads(out[key])
            except ValueError:
                out[key] = {}
    for key in ("has_backup", "is_read"):
        if key in out:
            out[key] = bool(out[key])
    return out
