"""Simulated ransom demand, the pay/decline decision and the attacker's response.

The demand is a database record shown in the lab UI. Paying can happen in two
ways, chosen by the frontend:

* ``lab``   - fictional LAB credits, recorded as a mock payment;
* ``papay`` - the user paid Papay's training merchant through Papay's normal
  QRIS page. The lab has no Supabase access, so it records the Papay
  transaction code reported by the browser and marks it **unverified**.

The attacker's response is chosen by the instructor when the session is
created. The "decryptor" restores files by regenerating the original
synthetic content from the session seed; SHA-256 comparison then proves
which files really came back. No decryption (or encryption) exists anywhere.
"""
from __future__ import annotations

import math
import random
import re
import uuid

from ..errors import LabError
from ..incident_manager import log_event, update_incidents
from ..notification_manager import notify
from ..sandbox import Sandbox, sha256_bytes
from ..storage import Storage, utcnow
from ..synthetic_data import generate_documents
from .. import mock_payment

RESPONSES = {
    "decryptor_works": "Decryptor works",
    "partial": "Partial decryption",
    "no_response": "No response",
    "re_extortion": "Re-extortion",
}
RESPONSE_CHOICES = tuple(RESPONSES) + ("random",)
PAPAY_TX_CODE = re.compile(r"^QR\d{6}[A-F0-9]{10}$")
MAX_DEMAND = 5_000_000  # matches Papay's QRIS limit
PARTIAL_RATIO = 0.6


class DemandError(LabError):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(status, code, message)


def resolve_response(choice: str, seed: int) -> str:
    if choice == "random":
        return random.Random(seed * 13 + 5).choice(list(RESPONSES))
    return choice


def amount_for(affected: int, round_no: int = 1) -> int:
    base = max(50_000, affected * 25_000)
    return min(MAX_DEMAND, base * (2 ** (round_no - 1)))


def create(storage: Storage, session_id: str, round_no: int, affected: int) -> dict:
    now = utcnow()
    demand = {
        "id": uuid.uuid4().hex, "session_id": session_id, "round": round_no,
        "amount": amount_for(affected, round_no), "status": "open", "created_at": now,
    }
    storage.execute(
        "INSERT INTO ransom_demands (id, session_id, round, amount, status, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, 'open', ?, ?)",
        (demand["id"], session_id, round_no, demand["amount"], now, now))
    log_event(storage, session_id, "notify", "ransom_demand", "high",
              f"Simulated ransom demand #{round_no} for {demand['amount']:,} (training amount).",
              details={"demand_id": demand["id"], "round": round_no})
    return get(storage, demand["id"])


def get(storage: Storage, demand_id: str) -> dict | None:
    return storage.one("SELECT * FROM ransom_demands WHERE id = ?", (demand_id,))


def for_session(storage: Storage, session_id: str) -> list[dict]:
    return storage.all("SELECT * FROM ransom_demands WHERE session_id = ? ORDER BY round", (session_id,))


def open_demand(storage: Storage, session_id: str) -> dict | None:
    return storage.one("SELECT * FROM ransom_demands WHERE session_id = ? AND status = 'open' ORDER BY round DESC LIMIT 1",
                       (session_id,))


def _load(storage: Storage, session_id: str, demand_id: str) -> tuple[dict, dict]:
    session = storage.one("SELECT * FROM security_sessions WHERE id = ?", (session_id,))
    if session is None:
        raise DemandError("not_found", "Simulation session not found.", 404)
    demand = get(storage, demand_id)
    if demand is None or demand["session_id"] != session_id:
        raise DemandError("not_found", "Ransom demand not found for this session.", 404)
    if demand["status"] != "open":
        raise DemandError("demand_closed", f"This demand is already {demand['status']}.")
    if session["state"] != "notified":
        raise DemandError("invalid_state", "Ransom decisions are only possible while the incident is open.")
    return session, demand


def decline(storage: Storage, session_id: str, demand_id: str) -> dict:
    with storage.transaction():
        _, demand = _load(storage, session_id, demand_id)
        storage.execute("UPDATE ransom_demands SET status = 'declined', note = ?, updated_at = ? WHERE id = ?",
                        ("Declined by the responder.", utcnow(), demand_id))
        log_event(storage, session_id, "payment", "ransom_declined", "info",
                  f"Responder declined ransom demand #{demand['round']}. Recovery will rely on backups.",
                  details={"demand_id": demand_id})
    return get(storage, demand_id)


def close_open_demands(storage: Storage, session_id: str, note: str) -> None:
    storage.execute("UPDATE ransom_demands SET status = 'declined', note = ?, updated_at = ? WHERE session_id = ? AND status = 'open'",
                    (note, utcnow(), session_id))


def pay(storage: Storage, sandbox: Sandbox, session_id: str, demand_id: str, channel: str,
        reference: str | None) -> dict:
    if channel not in ("lab", "papay"):
        raise DemandError("invalid_channel", "Channel must be 'lab' or 'papay'.", 400)
    if channel == "papay" and not PAPAY_TX_CODE.match(reference or ""):
        raise DemandError("invalid_reference", "A Papay QRIS transaction code (QR...) is required.", 400)

    with storage.transaction():
        session, demand = _load(storage, session_id, demand_id)
        if channel == "papay":
            dup = storage.one("SELECT id FROM ransom_demands WHERE payment_reference = ?", (reference,))
            if dup:
                raise DemandError("reference_used", "This Papay transaction was already used for a ransom payment.")
        else:
            payment = mock_payment.create(storage, "Simulated ransom recipient (fictional)", demand["amount"],
                                          f"Ransom demand {demand['round']}", session_id)
            payment = mock_payment.transition(storage, payment["reference"], "confirmed")
            reference = payment["reference"]

        now = utcnow()
        response = session["attacker_response"] or "no_response"
        if response == "re_extortion" and demand["round"] >= 2:
            response = "partial"  # the second payment yields a buggy decryptor

        restored, total = 0, 0
        next_demand = None
        if response in ("decryptor_works", "partial"):
            restored, total = _decrypt(storage, sandbox, session, demand, response)
        elif response == "no_response":
            log_event(storage, session_id, "payment", "attacker_no_response", "high",
                      "Attacker went silent after payment. No decryptor was delivered.", details={"demand_id": demand_id})
        else:  # re_extortion
            affected = storage.scalar("SELECT COUNT(*) FROM synthetic_documents WHERE session_id = ? AND status = 'locked'", (session_id,))

        storage.execute(
            "UPDATE ransom_demands SET status = 'paid', channel = ?, payment_reference = ?, payment_verified = ?,"
            " outcome = ?, files_restored = ?, paid_at = ?, updated_at = ?, note = ? WHERE id = ?",
            (channel, reference, 1 if channel == "lab" else 0, response, restored, now, now,
             "Paid with Papay balance (training merchant); reported by the browser, not verified by the lab."
             if channel == "papay" else "Paid with fictional LAB credits.", demand_id))
        log_event(storage, session_id, "payment", "ransom_paid", "high",
                  f"Ransom demand #{demand['round']} paid ({demand['amount']:,}, via "
                  f"{'Papay training payment ' + reference + ' - unverified' if channel == 'papay' else 'LAB credits'}).",
                  details={"demand_id": demand_id, "channel": channel, "reference": reference})

        if response == "re_extortion":
            next_demand = create(storage, session_id, demand["round"] + 1, affected)
            log_event(storage, session_id, "payment", "attacker_re_extortion", "critical",
                      f"Attacker demanded more instead of sending a decryptor: new demand {next_demand['amount']:,}.",
                      details={"demand_id": next_demand["id"]})
            notify(storage, session_id, "alert", "New ransom demand",
                   f"The attacker kept the payment and now demands {next_demand['amount']:,}. "
                   "Paying once marked the organisation as willing to pay.",
                   {"demand_id": next_demand["id"]})
        elif response == "no_response":
            notify(storage, session_id, "alert", "No decryptor received",
                   "The payment was made but the attacker never replied. Only backups can restore the files now.")

    return {"demand": get(storage, demand_id), "outcome": response, "outcome_label": RESPONSES[response],
            "restored": restored, "total_locked": total, "next_demand": next_demand}


def _decrypt(storage: Storage, sandbox: Sandbox, session: dict, demand: dict, response: str) -> tuple[int, int]:
    """Simulated decryptor: rebuild originals from the seed for some or all locked files."""
    sid = session["id"]
    locked = storage.all("SELECT * FROM synthetic_documents WHERE session_id = ? AND status = 'locked' ORDER BY filename", (sid,))
    if not locked:
        return 0, 0
    originals = {d.filename: d.content for d in generate_documents(session["document_count"], session["seed"])}
    if response == "partial":
        rng = random.Random(session["seed"] * 31 + demand["round"])
        chosen = set(d["id"] for d in rng.sample(locked, math.ceil(len(locked) * PARTIAL_RATIO)))
    else:
        chosen = {d["id"] for d in locked}
    now = utcnow()
    restored = 0
    for doc in locked:
        if doc["id"] in chosen and doc["filename"] in originals:
            digest = sandbox.write_document(sid, doc["filename"], originals[doc["filename"]])
            result = "restored" if digest == doc["original_sha256"] else "mismatch"
            if result == "restored":
                restored += 1
                storage.execute("UPDATE synthetic_documents SET status = 'restored', current_sha256 = ?, updated_at = ? WHERE id = ?",
                                (digest, now, doc["id"]))
            storage.execute(
                "INSERT INTO recovery_records (session_id, backup_id, document_id, original_sha256, restored_sha256, result, source, created_at)"
                " VALUES (?, NULL, ?, ?, ?, ?, 'decryptor', ?)", (sid, doc["id"], doc["original_sha256"], digest, result, now))
        else:
            storage.execute(
                "INSERT INTO recovery_records (session_id, backup_id, document_id, original_sha256, restored_sha256, result, source, created_at)"
                " VALUES (?, NULL, ?, ?, NULL, 'decryptor_failed', 'decryptor', ?)", (sid, doc["id"], doc["original_sha256"], now))
    total = len(locked)
    log_event(storage, sid, "payment", "decryptor_result", "info" if restored == total else "high",
              f"Attacker's decryptor restored {restored} of {total} locked files (verified with SHA-256).",
              details={"demand_id": demand["id"], "restored": restored, "total": total})
    update_incidents(storage, sid, "contained",
                     f"Ransom paid; decryptor restored {restored} of {total} files.")
    notify(storage, sid, "recovery", "Decryptor received" if restored == total else "Decryptor only partly worked",
           f"After payment, the attacker's tool restored {restored} of {total} synthetic documents. "
           + ("Even when it works, paying funds criminals." if restored == total
              else "The remaining files must come from backups."))
    return restored, total


def summary(storage: Storage, session_id: str) -> dict:
    demands = for_session(storage, session_id)
    paid = [d for d in demands if d["status"] == "paid"]
    rec = storage.one(
        "SELECT COALESCE(SUM(result = 'restored' AND source = 'decryptor'), 0) AS by_decryptor,"
        " COALESCE(SUM(result = 'restored' AND source = 'backup'), 0) AS by_backup"
        " FROM recovery_records WHERE session_id = ?", (session_id,))
    unrecoverable = storage.scalar(
        "SELECT COUNT(*) FROM synthetic_documents WHERE session_id = ? AND status IN ('unrecoverable', 'locked')", (session_id,))
    return {
        "demands": demands,
        "paid": bool(paid),
        "total_paid": sum(d["amount"] for d in paid),
        "channels": sorted({d["channel"] for d in paid}),
        "outcomes": [d["outcome"] for d in paid],
        "restored_by_decryptor": rec["by_decryptor"],
        "restored_by_backup": rec["by_backup"],
        "not_recovered": unrecoverable,
    }
