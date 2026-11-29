"""Fictional payment demonstration.

Completely independent of Papay's wallet: records live only in the lab's
SQLite file, amounts are in fictional LAB credits, and nothing here talks to
Supabase or any payment provider. Paying never affects recovery, which is
part of the lesson.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

from ..errors import LabError
from ..incident_manager import log_event
from ..storage import Storage, utcnow

STATUSES = ("pending", "confirmed", "failed")
FICTIONAL_RECIPIENTS = (
    "Training Adversary Group (fictional)",
    "Shadow Ledger Lab Persona (fictional)",
    "Exercise Recipient 01 (fictional)",
)


class PaymentError(LabError):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(status, code, message)


def _reference() -> str:
    stamp = datetime.now(timezone.utc).strftime("%y%m%d")
    return f"PLAB-{stamp}-{secrets.token_hex(3).upper()}"


def create(storage: Storage, recipient: str, amount: int, note: str | None, session_id: str | None) -> dict:
    now = utcnow()
    ref = _reference()
    storage.execute(
        "INSERT INTO mock_payment_records (reference, session_id, recipient, amount, currency, note, status, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, 'LAB', ?, 'pending', ?, ?)",
        (ref, session_id, recipient, amount, note, now, now))
    if session_id:
        log_event(storage, session_id, "payment", "mock_payment_created", "low",
                  f"Fictional payment {ref} of {amount:,} LAB created (pending).", details={"reference": ref})
    return get(storage, ref)


def get(storage: Storage, reference: str) -> dict | None:
    return storage.one("SELECT * FROM mock_payment_records WHERE reference = ?", (reference,))


def transition(storage: Storage, reference: str, new_status: str) -> dict:
    if new_status not in ("confirmed", "failed"):
        raise PaymentError("invalid_status", "Payments can only be confirmed or failed.", 400)
    with storage.transaction():
        payment = get(storage, reference)
        if payment is None:
            raise PaymentError("not_found", "Fictional payment not found.", 404)
        if payment["status"] != "pending":
            raise PaymentError("invalid_transition", f"Payment is already {payment['status']}.")
        storage.execute("UPDATE mock_payment_records SET status = ?, updated_at = ? WHERE reference = ?",
                        (new_status, utcnow(), reference))
        if payment["session_id"]:
            log_event(storage, payment["session_id"], "payment", f"mock_payment_{new_status}",
                      "low" if new_status == "confirmed" else "info",
                      f"Fictional payment {reference} {new_status}. No real funds exist or moved; "
                      "paying does not restore files.", details={"reference": reference})
    return get(storage, reference)


def history(storage: Storage, limit: int = 100, session_id: str | None = None) -> list[dict]:
    if session_id:
        return storage.all("SELECT * FROM mock_payment_records WHERE session_id = ? ORDER BY created_at DESC LIMIT ?",
                           (session_id, limit))
    return storage.all("SELECT * FROM mock_payment_records ORDER BY created_at DESC LIMIT ?", (limit,))


def stats(storage: Storage) -> dict:
    rows = storage.all("SELECT status, COUNT(*) AS n, COALESCE(SUM(amount), 0) AS total FROM mock_payment_records GROUP BY status")
    out = {s: {"count": 0, "amount": 0} for s in STATUSES}
    for r in rows:
        out[r["status"]] = {"count": r["n"], "amount": r["total"]}
    return out
