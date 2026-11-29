"""Simulation lifecycle engine.

A session moves through a fixed sequence of stages. Each step runs inside a
single SQLite transaction and checks the current state first, so steps can't
be skipped, repeated or run concurrently.

    created -> generate -> access -> discover -> analyze -> impact -> detect -> notify -> recover
                  (backup is optional, allowed before impact)

"access" narrates how the fictional attacker got in (initial_access module).
"notify" opens a simulated ransom demand (ransom_demand module); paying or
declining it happens while the session is "notified".

The "impact" stage is the simulated attack. It does NOT encrypt anything: it
replaces each synthetic file in the session's sandbox with a plain-text
training marker and sets its status to ``locked``. Originals can only come
back from a backup, which is exactly what the Recovery Center demonstrates.
"""
from __future__ import annotations

import secrets
import uuid

from .. import file_monitor, incident_manager, initial_access, notification_manager, ransom_demand, recovery_manager
from ..config import LabConfig
from ..errors import LabError
from ..file_monitor import LOCK_MARKER
from ..incident_manager import log_event
from ..sandbox import Sandbox, sha256_bytes
from ..storage import Storage, utcnow
from ..synthetic_data import classify, generate_documents

STATES = ("created", "generated", "accessed", "discovered", "analyzed", "impacted", "detected", "notified", "recovered")
STEPS: dict[str, tuple[str, str]] = {
    "generate": ("created", "generated"),
    "access": ("generated", "accessed"),
    "discover": ("accessed", "discovered"),
    "analyze": ("discovered", "analyzed"),
    "impact": ("analyzed", "impacted"),
    "detect": ("impacted", "detected"),
    "notify": ("detected", "notified"),
    "recover": ("notified", "recovered"),
}
BACKUP_ALLOWED_STATES = ("generated", "accessed", "discovered", "analyzed")
STEP_LABELS = {
    "generate": "Generate synthetic documents",
    "backup": "Create backup",
    "access": "Initial access",
    "discover": "Simulated file discovery",
    "analyze": "Document analysis",
    "impact": "Simulated encryption",
    "detect": "Integrity detection",
    "notify": "Incident notification",
    "recover": "Recovery",
}


class StepError(LabError):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(status, code, message)


def lock_marker(filename: str, session_id: str) -> bytes:
    return (
        LOCK_MARKER.decode() + "\n"
        "This synthetic file was replaced by a training marker during a Papay Security Lab exercise.\n"
        "No encryption was performed and no real data was involved.\n"
        f"Original document: {filename}\n"
        f"Session: {session_id}\n"
        "Restore it from a verified backup in the Recovery Center.\n"
    ).encode("utf-8")


class SimulationEngine:
    def __init__(self, storage: Storage, sandbox: Sandbox, config: LabConfig):
        self.storage = storage
        self.sandbox = sandbox
        self.config = config

    # -- sessions ----------------------------------------------------------
    def create_session(self, name: str, document_count: int, seed: int | None = None,
                       access_vector: str = "phishing_attachment", attacker_response: str = "decryptor_works") -> dict:
        count = self.storage.scalar("SELECT COUNT(*) FROM security_sessions")
        if count >= self.config.max_sessions:
            raise StepError("session_limit", f"Maximum of {self.config.max_sessions} sessions reached. Delete old sessions first.")
        sid = uuid.uuid4().hex
        now = utcnow()
        seed = seed if seed is not None else secrets.randbelow(1_000_000)
        vector = initial_access.resolve(access_vector, seed)
        response = ransom_demand.resolve_response(attacker_response, seed)
        self.storage.execute(
            "INSERT INTO security_sessions (id, name, seed, document_count, state, has_backup, access_vector,"
            " attacker_response, response_random, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'created', 0, ?, ?, ?, ?, ?)",
            (sid, name, seed, document_count, vector, response, 1 if attacker_response == "random" else 0, now, now))
        log_event(self.storage, sid, "session", "session_created", "info",
                  f"Simulation session '{name}' created ({document_count} documents, seed {seed}).")
        return self.get_session(sid)

    def get_session(self, session_id: str) -> dict | None:
        s = self.storage.one("SELECT * FROM security_sessions WHERE id = ?", (session_id,))
        if s:
            s["next_step"] = self.next_step(s)
            s["backup_allowed"] = s["state"] in BACKUP_ALLOWED_STATES and not s["has_backup"]
            s["access"] = initial_access.describe(s.get("access_vector"))
            demands = ransom_demand.for_session(self.storage, session_id)
            s["open_demand"] = next((d for d in reversed(demands) if d["status"] == "open"), None)
            s["ransom_paid"] = any(d["status"] == "paid" for d in demands)
            # A random response stays hidden from the UI until a payment reveals it.
            s["attacker_response_label"] = ("Random (hidden)" if s.get("response_random") and not s["ransom_paid"]
                                            else ransom_demand.RESPONSES.get(s.get("attacker_response") or "", "Not set"))
            if s.get("response_random") and not s["ransom_paid"]:
                s["attacker_response"] = "hidden"
            s["stats"] = self.storage.one(
                "SELECT COUNT(*) AS documents,"
                " COALESCE(SUM(status = 'locked'), 0) AS locked,"
                " COALESCE(SUM(status = 'restored'), 0) AS restored,"
                " COALESCE(SUM(status = 'unrecoverable'), 0) AS unrecoverable"
                " FROM synthetic_documents WHERE session_id = ?", (session_id,))
        return s

    def list_sessions(self) -> list[dict]:
        return [self.get_session(r["id"]) for r in
                self.storage.all("SELECT id FROM security_sessions ORDER BY created_at DESC")]

    def delete_session(self, session_id: str) -> None:
        with self.storage.transaction():
            self.storage.execute("DELETE FROM security_sessions WHERE id = ?", (session_id,))
        self.sandbox.delete_session(session_id)

    @staticmethod
    def next_step(session: dict) -> str | None:
        for step, (required, _) in STEPS.items():
            if session["state"] == required:
                return step
        return None

    # -- steps -----------------------------------------------------------------
    def run_step(self, session_id: str, step: str) -> dict:
        if step != "backup" and step not in STEPS:
            raise StepError("unknown_step", f"Unknown step '{step}'.", 400)
        with self.storage.transaction():
            session = self.storage.one("SELECT * FROM security_sessions WHERE id = ?", (session_id,))
            if session is None:
                raise StepError("not_found", "Simulation session not found.", 404)

            if step == "backup":
                if session["has_backup"]:
                    raise StepError("backup_exists", "This session already has a backup.")
                if session["state"] not in BACKUP_ALLOWED_STATES:
                    raise StepError("backup_not_allowed",
                                    "Backups can only be taken after generation and before the simulated attack.")
                result = recovery_manager.create_backup(self.storage, self.sandbox, session_id)
                return {"step": step, "session": None, "result": result}

            required, next_state = STEPS[step]
            if session["state"] != required:
                expected = self.next_step(session)
                raise StepError("invalid_order",
                                f"Cannot run '{step}' while the session is '{session['state']}'."
                                + (f" Next step is '{expected}'." if expected else " The scenario is complete."))
            result = getattr(self, f"_step_{step}")(session)
            now = utcnow()
            self.storage.execute(
                "UPDATE security_sessions SET state = ?, updated_at = ?, completed_at = ? WHERE id = ?",
                (next_state, now, now if next_state == "recovered" else None, session_id))
        return {"step": step, "session": self.get_session(session_id), "result": result}

    def _documents(self, session_id: str) -> list[dict]:
        return self.storage.all("SELECT * FROM synthetic_documents WHERE session_id = ? ORDER BY filename", (session_id,))

    def _set_status(self, doc_id: str, status: str, **extra) -> None:
        cols = ", ".join(f"{k} = ?" for k in extra)
        self.storage.execute(
            f"UPDATE synthetic_documents SET status = ?, updated_at = ?{', ' + cols if cols else ''} WHERE id = ?",
            (status, utcnow(), *extra.values(), doc_id))

    def _step_generate(self, session: dict) -> dict:
        sid = session["id"]
        docs = generate_documents(session["document_count"], session["seed"])
        now = utcnow()
        total_bytes = 0
        for d in docs:
            if len(d.content) > self.config.max_document_bytes:
                raise StepError("document_too_large", "Generated document exceeded the size cap.", 500)
            digest = self.sandbox.write_document(sid, d.filename, d.content)
            total_bytes += len(d.content)
            self.storage.execute(
                "INSERT INTO synthetic_documents (id, session_id, filename, doc_type, title, size_bytes, sensitivity,"
                " original_sha256, current_sha256, status, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, 'clean', ?, ?)",
                (uuid.uuid4().hex, sid, d.filename, d.doc_type, d.title, len(d.content), digest, digest, now, now))
        log_event(self.storage, sid, "generate", "documents_generated", "info",
                  f"Generated {len(docs)} synthetic financial documents ({total_bytes:,} bytes) and recorded SHA-256 baselines.")
        return {"documents": len(docs), "bytes": total_bytes}

    def _step_access(self, session: dict) -> dict:
        vector = session.get("access_vector") or "phishing_attachment"
        if not session.get("access_vector"):
            self.storage.execute("UPDATE security_sessions SET access_vector = ? WHERE id = ?", (vector, session["id"]))
        return initial_access.run(self.storage, session["id"], vector)

    def _step_discover(self, session: dict) -> dict:
        sid = session["id"]
        docs = self._documents(sid)
        for d in docs:
            self._set_status(d["id"], "discovered")
            log_event(self.storage, sid, "discover", "file_discovered", "low",
                      f"Simulated discovery of {d['filename']} ({d['size_bytes']} bytes).", d["id"])
        log_event(self.storage, sid, "discover", "discovery_completed", "medium",
                  f"Simulated discovery enumerated {len(docs)} files inside the session sandbox only.")
        return {"discovered": len(docs)}

    def _step_analyze(self, session: dict) -> dict:
        sid = session["id"]
        counts = {"low": 0, "medium": 0, "high": 0}
        for d in self._documents(sid):
            level = classify(d["doc_type"], d["size_bytes"])
            counts[level] += 1
            self._set_status(d["id"], "analyzed", sensitivity=level)
            log_event(self.storage, sid, "analyze", "file_classified", "low",
                      f"{d['filename']} classified as {level} sensitivity ({d['doc_type']}).", d["id"],
                      {"sensitivity": level})
        log_event(self.storage, sid, "analyze", "analysis_completed", "medium",
                  f"Metadata analysis: {counts['high']} high, {counts['medium']} medium, {counts['low']} low sensitivity documents.",
                  details=counts)
        return {"sensitivity": counts}

    def _step_impact(self, session: dict) -> dict:
        sid = session["id"]
        docs = self._documents(sid)
        for d in docs:
            # Manifest-only: the filename comes from the database row, and the
            # sandbox re-validates it before opening anything.
            self.sandbox.write_document(sid, d["filename"], lock_marker(d["filename"], sid))
            self._set_status(d["id"], "locked")
            log_event(self.storage, sid, "impact", "file_locked_simulated", "high",
                      f"{d['filename']} marked as locked (simulated, no encryption).", d["id"])
        log_event(self.storage, sid, "impact", "impact_completed", "critical",
                  f"Simulated encryption stage finished: {len(docs)} synthetic files replaced with training markers.")
        return {"locked": len(docs)}

    def _step_detect(self, session: dict) -> dict:
        result = file_monitor.scan(self.storage, self.sandbox, session["id"], stage="detect")
        if result["mismatched"] + result["missing"] == 0:
            raise StepError("nothing_detected", "Integrity scan found no changes to detect.")
        return result

    def _step_notify(self, session: dict) -> dict:
        sid = session["id"]
        docs = self._documents(sid)
        affected = sum(d["status"] == "locked" for d in docs)
        incident = incident_manager.open_incident(self.storage, sid, affected, len(docs), session["name"])
        alert = notification_manager.notify(
            self.storage, sid, "alert", "Mass file modification detected",
            f"File integrity monitoring flagged {affected} modified synthetic documents in '{session['name']}'. "
            "An incident has been opened.", {"incident_id": incident["id"], "affected_files": affected})
        notice = notification_manager.simulated_ransom_notice(self.storage, sid, session["name"], affected)
        log_event(self.storage, sid, "notify", "ransom_notice_simulated", "high",
                  "Simulated ransom notice generated inside the Security Lab (fictional, training only).",
                  details={"notification_id": notice["id"]})
        demand = ransom_demand.create(self.storage, sid, 1, affected)
        return {"incident": incident, "alert": alert, "ransom_notice": notice, "demand": demand}

    def _step_recover(self, session: dict) -> dict:
        ransom_demand.close_open_demands(self.storage, session["id"], "Closed: responder recovered without paying.")
        return recovery_manager.restore(self.storage, self.sandbox, session["id"])

    # -- documents ------------------------------------------------------------
    def documents(self, session_id: str) -> list[dict]:
        return self._documents(session_id)

    def document_preview(self, session_id: str, document_id: str, limit: int = 1200) -> dict | None:
        doc = self.storage.one("SELECT * FROM synthetic_documents WHERE id = ? AND session_id = ?", (document_id, session_id))
        if not doc:
            return None
        data = self.sandbox.read_document(session_id, doc["filename"]) or b""
        return {
            "document": doc,
            "sha256": sha256_bytes(data) if data else None,
            "preview": data[:limit].decode("utf-8", errors="replace"),
            "truncated": len(data) > limit,
        }
