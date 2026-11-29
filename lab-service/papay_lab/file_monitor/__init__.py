"""File integrity monitoring (FIM) for synthetic documents.

Compares the current SHA-256 of every manifest file with the baseline
recorded at generation time, records the result of each comparison, and
raises detection events using simple, explainable heuristics.
"""
from __future__ import annotations

import uuid

from ..incident_manager import log_event
from ..sandbox import Sandbox, sha256_bytes
from ..storage import Storage, utcnow

LOCK_MARKER = b"SIMULATED LOCK - PAPAY SECURITY LAB"
MASS_CHANGE_MIN_FILES = 3
MASS_CHANGE_RATIO = 0.3


def scan(storage: Storage, sandbox: Sandbox, session_id: str, stage: str = "monitor") -> dict:
    docs = storage.all(
        "SELECT id, filename, original_sha256, current_sha256 FROM synthetic_documents WHERE session_id = ? ORDER BY filename",
        (session_id,),
    )
    scan_id = uuid.uuid4().hex
    now = utcnow()
    matched, mismatched, missing, markers = 0, [], [], 0
    for doc in docs:
        data = sandbox.read_document(session_id, doc["filename"])
        if data is None:
            observed, result = None, "missing"
            missing.append(doc["filename"])
        else:
            observed = sha256_bytes(data)
            result = "match" if observed == doc["original_sha256"] else "mismatch"
        storage.execute(
            "INSERT INTO file_integrity_records (session_id, scan_id, document_id, expected_sha256, observed_sha256, result, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (session_id, scan_id, doc["id"], doc["original_sha256"], observed, result, now),
        )
        if observed and observed != doc["current_sha256"]:
            storage.execute("UPDATE synthetic_documents SET current_sha256 = ?, updated_at = ? WHERE id = ?",
                            (observed, now, doc["id"]))
        if result == "match":
            matched += 1
            continue
        if result == "missing":
            log_event(storage, session_id, stage, "file_missing", "high",
                      f"{doc['filename']} is missing from the monitored folder.", doc["id"])
            continue
        mismatched.append(doc["filename"])
        log_event(storage, session_id, stage, "integrity_violation", "medium",
                  f"SHA-256 mismatch on {doc['filename']}.", doc["id"],
                  {"expected": doc["original_sha256"], "observed": observed})
        if data.startswith(LOCK_MARKER):
            markers += 1

    total = len(docs)
    changed = len(mismatched) + len(missing)
    if markers:
        log_event(storage, session_id, stage, "lock_marker_detected", "high",
                  f"{markers} files contain the simulated lock marker.", details={"files": markers})
    mass = changed >= MASS_CHANGE_MIN_FILES and total and changed / total >= MASS_CHANGE_RATIO
    if mass:
        log_event(storage, session_id, stage, "mass_modification", "critical",
                  f"Mass modification detected: {changed} of {total} files changed in one scan.",
                  details={"changed": changed, "total": total})
    if not changed:
        log_event(storage, session_id, stage, "integrity_scan", "info",
                  f"Integrity scan completed: all {total} files match their baseline.")
    return {
        "scan_id": scan_id,
        "scanned_at": now,
        "total": total,
        "matched": matched,
        "mismatched": len(mismatched),
        "missing": len(missing),
        "lock_markers": markers,
        "mass_modification": bool(mass),
        "suspicious_files": (mismatched + missing)[:50],
    }


def latest_records(storage: Storage, session_id: str) -> list[dict]:
    scan_id = storage.scalar(
        "SELECT scan_id FROM file_integrity_records WHERE session_id = ? ORDER BY id DESC LIMIT 1", (session_id,))
    if not scan_id:
        return []
    return storage.all(
        "SELECT r.*, d.filename FROM file_integrity_records r JOIN synthetic_documents d ON d.id = r.document_id"
        " WHERE r.scan_id = ? ORDER BY d.filename", (scan_id,))


def scan_history(storage: Storage, session_id: str) -> list[dict]:
    return storage.all(
        "SELECT scan_id, MIN(created_at) AS scanned_at, COUNT(*) AS total,"
        " SUM(result = 'match') AS matched, SUM(result = 'mismatch') AS mismatched, SUM(result = 'missing') AS missing"
        " FROM file_integrity_records WHERE session_id = ? GROUP BY scan_id ORDER BY MIN(id) DESC LIMIT 20",
        (session_id,))
