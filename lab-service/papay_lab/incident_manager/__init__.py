"""Incident timeline and incident records."""
from __future__ import annotations

import json
import uuid

from ..storage import Storage, utcnow

SEVERITIES = ("info", "low", "medium", "high", "critical")
DETECTION_TYPES = ("integrity_violation", "lock_marker_detected", "mass_modification", "file_missing")


def log_event(storage: Storage, session_id: str | None, stage: str, event_type: str, severity: str,
              message: str, document_id: str | None = None, details: dict | None = None) -> None:
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity {severity}")
    storage.execute(
        "INSERT INTO security_events (session_id, stage, event_type, severity, message, document_id, details, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (session_id, stage, event_type, severity, message, document_id, json.dumps(details or {}), utcnow()),
    )


def timeline(storage: Storage, session_id: str, limit: int = 500, stage: str | None = None) -> list[dict]:
    sql = "SELECT * FROM security_events WHERE session_id = ?"
    params: list = [session_id]
    if stage:
        sql += " AND stage = ?"
        params.append(stage)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return list(reversed(storage.all(sql, params)))


def severity_for(affected: int, total: int) -> str:
    ratio = affected / total if total else 0
    if ratio >= 0.5:
        return "critical"
    if ratio >= 0.2:
        return "high"
    return "medium" if affected else "low"


def open_incident(storage: Storage, session_id: str, affected: int, total: int, session_name: str) -> dict:
    now = utcnow()
    incident = {
        "id": uuid.uuid4().hex,
        "session_id": session_id,
        "title": "Simulated ransomware incident",
        "severity": severity_for(affected, total),
        "status": "open",
        "affected_files": affected,
        "summary": (
            f"{affected} of {total} synthetic documents in '{session_name}' were marked as locked by the "
            "training scenario. File integrity monitoring detected the changes."
        ),
        "opened_at": now,
        "updated_at": now,
        "resolved_at": None,
    }
    storage.execute(
        "INSERT INTO incidents (id, session_id, title, severity, status, affected_files, summary, opened_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (incident["id"], session_id, incident["title"], incident["severity"], "open", affected,
         incident["summary"], now, now),
    )
    log_event(storage, session_id, "notify", "incident_opened", incident["severity"],
              f"Incident opened with severity {incident['severity']}.", details={"incident_id": incident["id"]})
    return incident


def update_incidents(storage: Storage, session_id: str, status: str, note: str) -> None:
    now = utcnow()
    resolved = now if status == "resolved" else None
    storage.execute(
        "UPDATE incidents SET status = ?, summary = summary || ' ' || ?, updated_at = ?, resolved_at = ?"
        " WHERE session_id = ? AND status != 'resolved'",
        (status, note, now, resolved, session_id),
    )


def list_incidents(storage: Storage, session_id: str | None = None) -> list[dict]:
    if session_id:
        return storage.all("SELECT * FROM incidents WHERE session_id = ? ORDER BY opened_at DESC", (session_id,))
    return storage.all("SELECT * FROM incidents ORDER BY opened_at DESC LIMIT 100")
