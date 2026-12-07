"""Status-only simulation engine.

A simulation targets exactly one Papay user and moves through

    created -> running -> detected -> contained -> resolved
    (any non-final state) -> stopped

Every step only updates rows in the lab's SQLite database. The target is
re-validated with Papay (through the signed gateway) when the simulation is
created AND again when it is started, so revoked consent, suspension or a
role change always wins.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from . import scenarios
from .errors import LabError
from .papay_gateway import Gateway
from .storage import Storage, utcnow

SIM_ID_RE = re.compile(r"^SIM-\d{4}-\d{3,6}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

ACTIVE = ("created", "running", "detected", "contained")
FINAL = ("resolved", "stopped")
NEXT = {"created": "running", "running": "detected", "detected": "contained", "contained": "resolved"}
STAMP = {"running": "started_at", "detected": "detected_at", "contained": "contained_at",
         "resolved": "resolved_at", "stopped": "stopped_at"}
STEP_SEVERITY = {"running": "medium", "detected": "high", "contained": "medium", "resolved": "info", "stopped": "info"}

INELIGIBLE = {
    "not_found": "No Papay account exists with this user ID.",
    "admin_account": "Admin accounts can never be simulation targets.",
    "account_inactive": "This Papay account is not active.",
    "no_consent": "This user has not opted into security simulations.",
}


@dataclass(frozen=True)
class Admin:
    id: str
    email: str
    name: str = ""


class SimulationEngine:
    def __init__(self, storage: Storage, gateway: Gateway):
        self.storage = storage
        self.gateway = gateway

    # ------------------------------------------------------------------ helpers
    def log(self, sim_id: str | None, actor: str, action: str, severity: str, message: str, **details) -> None:
        self.storage.execute(
            "INSERT INTO activity_log (simulation_id, actor, action, severity, message, details, created_at) VALUES (?,?,?,?,?,?,?)",
            (sim_id, actor, action, severity, message, json.dumps(details), utcnow()),
        )

    def _validated_target(self, user_id: str, admin: Admin) -> dict:
        if not isinstance(user_id, str) or not UUID_RE.match(user_id):
            raise LabError(400, "invalid_target", "Select exactly one Papay user by ID.")
        result = self.gateway.check_target(user_id, admin.id) or {}
        if not result.get("eligible"):
            reason = result.get("reason") or "not_found"
            raise LabError(409, "target_ineligible", INELIGIBLE.get(reason, "This user cannot be targeted."), {"reason": reason})
        user = result.get("user") or {}
        if user.get("id") != user_id:
            raise LabError(502, "gateway_mismatch", "Papay returned a different user than requested.")
        return user

    def _require(self, sim_id: str) -> dict:
        if not isinstance(sim_id, str) or not SIM_ID_RE.match(sim_id):
            raise LabError(400, "invalid_id", "Invalid simulation ID.")
        sim = self.storage.one("SELECT * FROM simulations WHERE id = ?", (sim_id,))
        if not sim:
            raise LabError(404, "not_found", "Simulation not found.")
        return sim

    # ------------------------------------------------------------------ create
    def create(self, admin: Admin, sim_type: str, target_user_id: str, severity: str | None = None,
               ransom_amount: int | None = None, note: str | None = None) -> dict:
        if sim_type not in scenarios.SCENARIOS:
            raise LabError(400, "invalid_type", "Unknown simulation type.")
        scenario = scenarios.SCENARIOS[sim_type]
        ransom = scenario.get("ransom")
        if ransom:
            amount = ransom["default"] if ransom_amount is None else ransom_amount
            if not ransom["min"] <= amount <= ransom["max"] or amount % 1000:
                raise LabError(400, "invalid_ransom", f"Ransom must be a multiple of Rp 1.000 between Rp {ransom['min']:,} and Rp {ransom['max']:,}.".replace(",", "."))
        elif ransom_amount is not None:
            raise LabError(400, "invalid_ransom", "Only ransomware simulations have a ransom amount.")
        else:
            amount = None

        user = self._validated_target(target_user_id, admin)
        now = utcnow()
        year = datetime.now(timezone.utc).year
        with self.storage.transaction():
            seq = (self.storage.scalar("SELECT MAX(seq) FROM simulations WHERE year = ?", (year,)) or 0) + 1
            sim_id = f"SIM-{year}-{seq:03d}"
            self.storage.execute(
                """INSERT INTO simulations (id, year, seq, simulation_type, title, severity, status, target_user_id,
                       target_name, target_email, created_by_id, created_by_email, note, ransom_amount, payment_status,
                       created_at, updated_at)
                   VALUES (?,?,?,?,?,?,'created',?,?,?,?,?,?,?,?,?,?)""",
                (sim_id, year, seq, sim_type, scenario["label"], severity or scenario["severity"], user["id"],
                 user.get("full_name", ""), user.get("email", ""), admin.id, admin.email, note or None, amount,
                 "unpaid" if amount else None, now, now),
            )
            for pos, (name, kind) in enumerate(scenario.get("affected_items", []), start=1):
                self.storage.execute(
                    "INSERT INTO affected_items (simulation_id, position, name, kind, status, updated_at) VALUES (?,?,?,?, 'unaffected', ?)",
                    (sim_id, pos, name, kind, now),
                )
            self.log(sim_id, admin.email, "simulation.created", "info",
                     f"{scenario['label']} created for {user.get('email')} (target validated with Papay).",
                     target_user_id=user["id"])
        return self.get(sim_id)

    # ------------------------------------------------------------------ lifecycle
    def transition(self, admin: Admin, sim_id: str, to: str) -> dict:
        sim = self._require(sim_id)
        if to not in STAMP:
            raise LabError(400, "invalid_status", "Unknown target status.")
        if to == "stopped":
            if sim["status"] in FINAL:
                raise LabError(409, "already_finished", "This simulation has already finished.")
        elif NEXT.get(sim["status"]) != to:
            raise LabError(409, "invalid_transition",
                           f"Cannot move from '{sim['status']}' to '{to}'.",
                           {"current": sim["status"], "allowed": [s for s in (NEXT.get(sim["status"]), "stopped") if s]})
        if to == "running":
            # Consent, role and status are re-checked at start time.
            self._validated_target(sim["target_user_id"], admin)

        scenario = scenarios.SCENARIOS[sim["simulation_type"]]
        now = utcnow()
        with self.storage.transaction():
            cur = self.storage.execute(
                f"UPDATE simulations SET status = ?, {STAMP[to]} = ?, updated_at = ? WHERE id = ? AND status = ?",
                (to, now, now, sim_id, sim["status"]),
            )
            if cur.rowcount != 1:
                raise LabError(409, "concurrent_update", "The simulation changed meanwhile. Reload and try again.")
            if to == "running":
                self.storage.execute("UPDATE affected_items SET status = 'encrypted_simulated', updated_at = ? WHERE simulation_id = ?", (now, sim_id))
            if to in ("resolved", "stopped"):
                self.storage.execute(
                    "UPDATE affected_items SET status = 'recovered', recovered_by = 'incident_response', updated_at = ? "
                    "WHERE simulation_id = ? AND status = 'encrypted_simulated'", (now, sim_id))
            message = scenario["timeline"].get(to) if to != "stopped" else "Simulation stopped by an administrator."
            self.log(sim_id, admin.email, f"simulation.{to}", STEP_SEVERITY[to], message)
            # Queue the event for Papay in the same transaction as the status change.
            if to == "running":
                self._enqueue(sim_id, "create", now)
            elif sim["started_at"]:
                self._enqueue(sim_id, f"status:{to}", now)
        self.deliver_pending(sim_id)
        return self.get(sim_id)

    # ------------------------------------------------------------------ event delivery (outbox)
    def _enqueue(self, sim_id: str, kind: str, now: str) -> None:
        self.storage.execute(
            "INSERT OR IGNORE INTO event_deliveries (simulation_id, kind, status, next_attempt_at, created_at, updated_at) "
            "VALUES (?, ?, 'pending', ?, ?, ?)", (sim_id, kind, now, now, now))
        if kind == "create":
            self.storage.execute("UPDATE simulations SET delivery_status = 'pending' WHERE id = ?", (sim_id,))

    def _event_payload(self, sim: dict) -> dict:
        s = scenarios.SCENARIOS[sim["simulation_type"]]
        items = self.storage.all("SELECT position, name, kind FROM affected_items WHERE simulation_id = ? ORDER BY position", (sim["id"],))
        payload = {
            "incident_id": sim["id"], "user_id": sim["target_user_id"], "simulation_type": sim["simulation_type"],
            "title": s["alert_title"], "message": s["papay"]["message"], "severity": sim["severity"], "status": "detected",
            "details": {k: s["papay"][k] for k in ("what_happened", "why_alert", "red_flags", "recommended_actions")},
            "affected_items": items,
            # Real identity of the attacker = the admin who launched it (Papay shows it to admins only),
            # plus fictional indicators the victim sees as training material.
            "launched_by": sim["created_by_id"],
            "attacker": scenarios.attacker_indicators(sim["id"], sim["simulation_type"]),
        }
        if sim["ransom_amount"]:
            payload["ransom_amount"] = sim["ransom_amount"]
        return payload

    def _attempt(self, delivery: dict) -> None:
        sim = self.storage.one("SELECT * FROM simulations WHERE id = ?", (delivery["simulation_id"],))
        kind = delivery["kind"]
        now = utcnow()
        if kind != "create":
            create = self.storage.one("SELECT status FROM event_deliveries WHERE simulation_id = ? AND kind = 'create'", (sim["id"],))
            if not create or create["status"] == "rejected":
                return self._finish(delivery, "rejected", "The incident was never accepted by Papay.")
            if create["status"] != "delivered":
                return  # status updates wait until the incident exists in Papay
        try:
            if kind == "create":
                result = self.gateway.deliver_event(self._event_payload(sim)) or {}
                if result.get("accepted"):
                    note = "Papay already had this incident (idempotent retry)." if result.get("duplicate") else None
                    return self._finish(delivery, "delivered", note)
                return self._finish(delivery, "rejected", f"Papay refused the event: {result.get('reason', 'unknown')}.")
            result = self.gateway.update_event_status(sim["id"], sim["target_user_id"], kind.split(":", 1)[1]) or {}
            if result.get("updated"):
                return self._finish(delivery, "delivered", None)
            return self._finish(delivery, "rejected", f"Papay refused the status update: {result.get('reason', 'unknown')}.")
        except LabError as err:
            attempts = delivery["attempts"] + 1
            delay = min(30 * 2 ** (attempts - 1), 900)
            next_at = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() + delay, timezone.utc)
            with self.storage.transaction():
                self.storage.execute(
                    "UPDATE event_deliveries SET status = 'failed', attempts = ?, last_error = ?, next_attempt_at = ?, updated_at = ? WHERE id = ?",
                    (attempts, err.message[:300], next_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"), now, delivery["id"]))
                if kind == "create":
                    self.storage.execute("UPDATE simulations SET delivery_status = 'failed' WHERE id = ?", (sim["id"],))
                self.log(sim["id"], "system", "delivery.failed", "medium",
                         f"Delivery of '{kind}' to Papay failed (attempt {attempts}): {err.message} Retrying in {delay}s.")

    def _finish(self, delivery: dict, status: str, note: str | None) -> None:
        now = utcnow()
        sim_id, kind = delivery["simulation_id"], delivery["kind"]
        with self.storage.transaction():
            self.storage.execute(
                "UPDATE event_deliveries SET status = ?, attempts = attempts + 1, last_error = ?, delivered_at = ?, updated_at = ? WHERE id = ?",
                (status, note if status != "delivered" else None, now if status == "delivered" else None, now, delivery["id"]))
            if kind == "create":
                self.storage.execute("UPDATE simulations SET delivery_status = ? WHERE id = ?", (status, sim_id))
            if status == "delivered":
                what = "Security event delivered to the target's Papay account." if kind == "create" else f"Status '{kind[7:]}' synced to Papay."
                self.log(sim_id, "system", "delivery.delivered", "info", what + (f" {note}" if note else ""))
            else:
                self.log(sim_id, "system", "delivery.rejected", "high", note or "Delivery rejected.")

    def deliver_pending(self, sim_id: str | None = None, due_only: bool = False) -> int:
        """Attempt pending/failed deliveries, oldest first ('create' before status updates)."""
        where = "status IN ('pending', 'failed')"
        params: list = []
        if sim_id:
            where += " AND simulation_id = ?"
            params.append(sim_id)
        if due_only:
            where += " AND next_attempt_at <= ?"
            params.append(utcnow())
        rows = self.storage.all(f"SELECT * FROM event_deliveries WHERE {where} ORDER BY simulation_id, kind != 'create', id", params)
        for row in rows:
            self._attempt(row)
        return len(rows)

    def retry(self, admin: Admin, sim_id: str) -> dict:
        self._require(sim_id)
        now = utcnow()
        cur = self.storage.execute(
            "UPDATE event_deliveries SET status = 'pending', next_attempt_at = ?, updated_at = ? WHERE simulation_id = ? AND status = 'failed'",
            (now, now, sim_id))
        if cur.rowcount == 0:
            raise LabError(409, "nothing_to_retry", "There is no failed delivery to retry for this simulation.")
        self.log(sim_id, admin.email, "delivery.retry", "info", "Manual retry of failed deliveries requested.")
        self.deliver_pending(sim_id)
        return self.get(sim_id)

    def deliveries(self, status: str | None = None, limit: int = 100) -> list[dict]:
        if status:
            return self.storage.all(
                "SELECT d.*, s.target_email FROM event_deliveries d JOIN simulations s ON s.id = d.simulation_id "
                "WHERE d.status = ? ORDER BY d.updated_at DESC LIMIT ?", (status, limit))
        return self.storage.all(
            "SELECT d.*, s.target_email FROM event_deliveries d JOIN simulations s ON s.id = d.simulation_id "
            "ORDER BY d.updated_at DESC LIMIT ?", (limit,))

    def sync_payments(self, sim_ids: list[str] | None = None) -> int:
        """Read back the virtual ransom payment status from Papay for delivered, unpaid ransomware incidents."""
        sql = ("SELECT id FROM simulations WHERE simulation_type = 'ransomware' AND delivery_status = 'delivered' "
               "AND payment_status = 'unpaid'")
        params: list = []
        if sim_ids:
            sql += f" AND id IN ({','.join('?' * len(sim_ids))})"
            params.extend(sim_ids)
        ids = [r["id"] for r in self.storage.all(sql + " LIMIT 50", params)]
        if not ids:
            return 0
        changed = 0
        for remote in self.gateway.get_event_status(ids):
            if remote.get("payment_status") != "paid" or remote.get("incident_id") not in ids:
                continue
            now = utcnow()
            with self.storage.transaction():
                cur = self.storage.execute(
                    "UPDATE simulations SET payment_status = 'paid', paid_at = ?, updated_at = ? WHERE id = ? AND payment_status = 'unpaid'",
                    (remote.get("paid_at") or now, now, remote["incident_id"]))
                if cur.rowcount:
                    changed += 1
                    self.storage.execute(
                        "UPDATE affected_items SET status = 'recovered', recovered_by = 'ransom_payment', updated_at = ? "
                        "WHERE simulation_id = ? AND status != 'recovered'", (now, remote["incident_id"]))
                    self.log(remote["incident_id"], "system", "payment.paid", "medium",
                             "The target paid the simulated ransom with virtual Papay balance. The five synthetic documents are marked recovered.")
        return changed

    # ------------------------------------------------------------------ queries
    def get(self, sim_id: str) -> dict:
        sim = self._require(sim_id)
        sim["scenario"] = scenarios.describe(sim["simulation_type"])
        sim["affected_items"] = self.storage.all(
            "SELECT position, name, kind, status, recovered_by, updated_at FROM affected_items WHERE simulation_id = ? ORDER BY position", (sim_id,))
        sim["timeline"] = self.storage.all(
            "SELECT id, actor, action, severity, message, created_at FROM activity_log WHERE simulation_id = ? ORDER BY id", (sim_id,))
        sim["deliveries"] = self.storage.all(
            "SELECT kind, status, attempts, last_error, next_attempt_at, delivered_at, updated_at FROM event_deliveries "
            "WHERE simulation_id = ? ORDER BY id", (sim_id,))
        sim["allowed_transitions"] = [s for s in (NEXT.get(sim["status"]), "stopped" if sim["status"] in ACTIVE else None) if s]
        sim["is_simulation"] = True
        sim["attacker_indicators"] = scenarios.attacker_indicators(sim["id"], sim["simulation_type"])
        return sim

    def list(self, status: str | None = None, search: str | None = None, limit: int = 50, offset: int = 0) -> dict:
        where, params = [], []
        if status == "active":
            where.append(f"status IN ({','.join('?' * len(ACTIVE))})")
            params.extend(ACTIVE)
        elif status:
            where.append("status = ?")
            params.append(status)
        if search:
            where.append("(id LIKE ? ESCAPE '\\' OR target_email LIKE ? ESCAPE '\\' OR target_name LIKE ? ESCAPE '\\')")
            like = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params.extend([like, like, like])
        sql_where = f" WHERE {' AND '.join(where)}" if where else ""
        total = self.storage.scalar(f"SELECT COUNT(*) FROM simulations{sql_where}", params)
        rows = self.storage.all(f"SELECT * FROM simulations{sql_where} ORDER BY created_at DESC, seq DESC LIMIT ? OFFSET ?",
                                (*params, limit, offset))
        return {"total": total, "simulations": rows}

    def incidents(self, limit: int = 100) -> list[dict]:
        """An incident exists once a simulation has started (it then has something to detect)."""
        return self.storage.all(
            """SELECT id AS incident_id, id AS simulation_id, title, simulation_type, severity, status, target_user_id,
                      target_name, target_email, started_at, detected_at, resolved_at, stopped_at, delivery_status, created_at
                 FROM simulations WHERE started_at IS NOT NULL ORDER BY started_at DESC LIMIT ?""", (limit,))

    def activity(self, limit: int = 50, before: int | None = None) -> list[dict]:
        if before:
            return self.storage.all("SELECT * FROM activity_log WHERE id < ? ORDER BY id DESC LIMIT ?", (before, limit))
        return self.storage.all("SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,))

    def stats(self) -> dict:
        by_status = {r["status"]: r["n"] for r in self.storage.all("SELECT status, COUNT(*) AS n FROM simulations GROUP BY status")}
        by_type = {r["simulation_type"]: r["n"] for r in self.storage.all(
            "SELECT simulation_type, COUNT(*) AS n FROM simulations GROUP BY simulation_type")}
        return {
            "total_simulations": sum(by_status.values()),
            "active_simulations": sum(by_status.get(s, 0) for s in ACTIVE),
            "detected_simulations": self.storage.scalar("SELECT COUNT(*) FROM simulations WHERE detected_at IS NOT NULL"),
            "resolved_simulations": by_status.get("resolved", 0),
            "stopped_simulations": by_status.get("stopped", 0),
            "total_incidents": self.storage.scalar("SELECT COUNT(*) FROM simulations WHERE started_at IS NOT NULL"),
            "by_status": {s: by_status.get(s, 0) for s in (*ACTIVE, *FINAL)},
            "by_type": {t: by_type.get(t, 0) for t in scenarios.TYPES},
            "recent_activity": self.activity(8),
        }
