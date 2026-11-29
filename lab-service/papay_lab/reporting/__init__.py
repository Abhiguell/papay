"""Statistics and exportable reports (JSON and CSV)."""
from __future__ import annotations

import csv
import io

from .. import file_monitor, incident_manager, initial_access, mock_payment, notification_manager, ransom_demand, recovery_manager
from ..incident_manager import DETECTION_TYPES
from ..storage import Storage, utcnow

REPORT_VERSION = "1.0"
_DETECTION_SQL = "(" + ",".join(f"'{t}'" for t in DETECTION_TYPES) + ")"


def overview(storage: Storage) -> dict:
    sessions = storage.scalar("SELECT COUNT(*) FROM security_sessions") or 0
    by_state = {r["state"]: r["n"] for r in storage.all("SELECT state, COUNT(*) AS n FROM security_sessions GROUP BY state")}
    affected = storage.scalar(
        "SELECT COUNT(*) FROM synthetic_documents WHERE status IN ('locked', 'restored', 'unrecoverable')") or 0
    active_incidents = storage.scalar("SELECT COUNT(*) FROM incidents WHERE status != 'resolved'") or 0
    detections = storage.scalar(f"SELECT COUNT(*) FROM security_events WHERE event_type IN {_DETECTION_SQL}") or 0
    rec = storage.one("SELECT COUNT(*) AS attempted, COALESCE(SUM(result = 'restored'), 0) AS restored FROM recovery_records")
    attempted = rec["attempted"] or 0
    restored = rec["restored"] or 0
    severity = {r["severity"]: r["n"] for r in storage.all(
        "SELECT severity, COUNT(*) AS n FROM security_events GROUP BY severity")}
    per_session = storage.all(
        "SELECT s.id, s.name, s.state, s.created_at,"
        f" (SELECT COUNT(*) FROM security_events e WHERE e.session_id = s.id AND e.event_type IN {_DETECTION_SQL}) AS detections,"
        " (SELECT COUNT(*) FROM synthetic_documents d WHERE d.session_id = s.id AND d.status IN ('locked','restored','unrecoverable')) AS affected,"
        " (SELECT COUNT(*) FROM synthetic_documents d WHERE d.session_id = s.id AND d.status = 'restored') AS restored"
        " FROM security_sessions s ORDER BY s.created_at DESC LIMIT 8")
    recent = storage.all(
        "SELECT e.id, e.session_id, s.name AS session_name, e.stage, e.event_type, e.severity, e.message, e.created_at"
        " FROM security_events e LEFT JOIN security_sessions s ON s.id = e.session_id"
        " WHERE e.event_type NOT IN ('file_discovered', 'file_classified', 'file_locked_simulated', 'integrity_violation')"
        " ORDER BY e.id DESC LIMIT 12")
    return {
        "generated_at": utcnow(),
        "total_sessions": sessions,
        "sessions_by_state": by_state,
        "affected_files": affected,
        "active_incidents": active_incidents,
        "detections": detections,
        "recovery": {
            "attempted": attempted,
            "restored": restored,
            "success_rate": round(restored / attempted, 4) if attempted else None,
        },
        "events_by_severity": {s: severity.get(s, 0) for s in incident_manager.SEVERITIES},
        "sessions": list(reversed(per_session)),
        "payments": mock_payment.stats(storage),
        "ransom": storage.one(
            "SELECT COUNT(DISTINCT CASE WHEN status = 'paid' THEN session_id END) AS sessions_paid,"
            " COALESCE(SUM(CASE WHEN status = 'paid' THEN amount END), 0) AS total_paid,"
            " COALESCE(SUM(CASE WHEN status = 'paid' THEN files_restored END), 0) AS files_from_decryptor"
            " FROM ransom_demands"),
        "access_vectors": {r["access_vector"]: r["n"] for r in storage.all(
            "SELECT access_vector, COUNT(*) AS n FROM security_sessions WHERE access_vector IS NOT NULL GROUP BY access_vector")},
        "recent_events": recent,
    }


def session_report(storage: Storage, engine, session_id: str) -> dict:
    session = engine.get_session(session_id)
    docs = engine.documents(session_id)
    events = incident_manager.timeline(storage, session_id, limit=2000)
    detections = [e for e in events if e["event_type"] in DETECTION_TYPES]
    recovery = recovery_manager.recovery_records(storage, session_id)
    restored = sum(r["result"] == "restored" for r in recovery)
    return {
        "report_version": REPORT_VERSION,
        "generated_at": utcnow(),
        "disclaimer": "Papay Security Lab simulation report. All documents, payments and incidents are synthetic.",
        "session": session,
        "initial_access": initial_access.describe(storage.scalar(
            "SELECT access_vector FROM security_sessions WHERE id = ?", (session_id,))),
        "pay_vs_restore": ransom_demand.summary(storage, session_id),
        "incident_summary": incident_manager.list_incidents(storage, session_id),
        "file_integrity": {
            "scans": file_monitor.scan_history(storage, session_id),
            "latest": file_monitor.latest_records(storage, session_id),
        },
        "detection_statistics": {
            "total": len(detections),
            "by_type": _count(detections, "event_type"),
            "by_severity": _count(events, "severity"),
        },
        "recovery": {
            "backups": recovery_manager.list_backups(storage, session_id),
            "attempted": len(recovery),
            "restored": restored,
            "success_rate": round(restored / len(recovery), 4) if recovery else None,
            "records": recovery,
        },
        "documents": docs,
        "notifications": notification_manager.list_notifications(storage, session_id),
        "mock_payments": mock_payment.history(storage, session_id=session_id),
        "timeline": events,
    }


def _count(rows: list[dict], key: str) -> dict:
    out: dict[str, int] = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + 1
    return out


def _safe_cell(value) -> str:
    """Neutralise spreadsheet formula injection (CWE-1236)."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _csv(header: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([_safe_cell(v) for v in r])
    return buf.getvalue()


def documents_csv(storage: Storage, engine, session_id: str) -> str:
    recovery = {r["document_id"]: r for r in reversed(recovery_manager.recovery_records(storage, session_id))}
    rows = []
    for d in engine.documents(session_id):
        r = recovery.get(d["id"], {})
        rows.append([d["filename"], d["doc_type"], d["sensitivity"], d["size_bytes"], d["status"],
                     d["original_sha256"], d["current_sha256"], r.get("restored_sha256"), r.get("result"), r.get("source")])
    return _csv(["filename", "doc_type", "sensitivity", "size_bytes", "status", "original_sha256",
                 "current_sha256", "restored_sha256", "recovery_result", "recovery_source"], rows)


def events_csv(storage: Storage, session_id: str) -> str:
    rows = [[e["id"], e["created_at"], e["stage"], e["event_type"], e["severity"], e["message"], e["document_id"]]
            for e in incident_manager.timeline(storage, session_id, limit=5000)]
    return _csv(["id", "created_at", "stage", "event_type", "severity", "message", "document_id"], rows)


def summary_csv(storage: Storage, engine) -> str:
    rows = []
    for s in engine.list_sessions():
        st = s["stats"]
        det = storage.scalar(
            f"SELECT COUNT(*) FROM security_events WHERE session_id = ? AND event_type IN {_DETECTION_SQL}", (s["id"],))
        pvr = ransom_demand.summary(storage, s["id"])
        rows.append([s["id"], s["name"], s["state"], s["document_count"], st["locked"], st["restored"],
                     st["unrecoverable"], det, s["has_backup"], s.get("access_vector"), s["attacker_response_label"],
                     pvr["total_paid"], pvr["restored_by_decryptor"], pvr["restored_by_backup"],
                     s["created_at"], s["completed_at"]])
    return _csv(["session_id", "name", "state", "documents", "locked", "restored", "unrecoverable",
                 "detections", "has_backup", "access_vector", "attacker_response", "ransom_paid",
                 "restored_by_decryptor", "restored_by_backup", "created_at", "completed_at"], rows)
