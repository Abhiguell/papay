"""In-app notifications, including the simulated ransom notice.

The ransom notice exists only as a database record rendered inside the
Papay Security Lab UI. It is explicitly labelled as a training simulation,
names a fictional currency, and includes the recommended defensive response.
No file is ever dropped on disk for it.
"""
from __future__ import annotations

import json
import uuid

from ..storage import Storage, utcnow

KINDS = ("alert", "ransom_notice", "info", "recovery")


def notify(storage: Storage, session_id: str | None, kind: str, title: str, body: str,
           details: dict | None = None) -> dict:
    if kind not in KINDS:
        raise ValueError(f"unknown notification kind {kind}")
    record = {
        "id": uuid.uuid4().hex, "session_id": session_id, "kind": kind, "title": title,
        "body": body, "details": details or {}, "is_read": False, "created_at": utcnow(),
    }
    storage.execute(
        "INSERT INTO notifications (id, session_id, kind, title, body, details, is_read, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
        (record["id"], session_id, kind, title, body, json.dumps(record["details"]), record["created_at"]),
    )
    return record


def simulated_ransom_notice(storage: Storage, session_id: str, session_name: str, affected: int) -> dict:
    demand = max(500, affected * 150)
    body = (
        "SIMULATION ONLY - Papay Security Lab training scenario.\n\n"
        f"In a real ransomware incident, attackers usually display a message demanding payment. "
        f"For this exercise, {affected} synthetic documents in session '{session_name}' were marked as locked, "
        f"and the scenario 'demands' {demand:,} LAB credits, a fictional unit with no monetary value.\n\n"
        "Recommended response: do not pay. Isolate affected systems, preserve evidence, "
        "verify your backups, restore from a known-good copy, and report the incident."
    )
    return notify(storage, session_id, "ransom_notice", "Simulated ransom notice", body, {
        "demand_amount": demand,
        "currency": "LAB",
        "fictional": True,
        "affected_files": affected,
    })


def list_notifications(storage: Storage, session_id: str | None = None, limit: int = 100) -> list[dict]:
    if session_id:
        return storage.all(
            "SELECT * FROM notifications WHERE session_id = ? ORDER BY created_at DESC LIMIT ?", (session_id, limit))
    return storage.all("SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?", (limit,))


def mark_read(storage: Storage, notification_id: str) -> bool:
    cur = storage.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (notification_id,))
    return cur.rowcount > 0
