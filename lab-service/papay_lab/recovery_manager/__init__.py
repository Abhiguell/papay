"""Backups, backup verification and recovery of synthetic documents."""
from __future__ import annotations

import uuid

from ..incident_manager import log_event, update_incidents
from ..notification_manager import notify
from ..sandbox import Sandbox, sha256_bytes
from ..storage import Storage, utcnow


def create_backup(storage: Storage, sandbox: Sandbox, session_id: str) -> dict:
    docs = storage.all("SELECT id, filename, original_sha256 FROM synthetic_documents WHERE session_id = ?", (session_id,))
    backup_id = uuid.uuid4().hex
    now = utcnow()
    total = 0
    storage.execute(
        "INSERT INTO backups (id, session_id, file_count, total_bytes, verification_status, created_at) VALUES (?, ?, 0, 0, 'unverified', ?)",
        (backup_id, session_id, now))
    for doc in docs:
        data = sandbox.read_document(session_id, doc["filename"])
        if data is None:
            continue
        digest = sandbox.write_backup(session_id, backup_id, doc["filename"], data)
        total += len(data)
        storage.execute("INSERT INTO backup_files (backup_id, document_id, filename, sha256) VALUES (?, ?, ?, ?)",
                        (backup_id, doc["id"], doc["filename"], digest))
    count = storage.scalar("SELECT COUNT(*) FROM backup_files WHERE backup_id = ?", (backup_id,))
    storage.execute("UPDATE backups SET file_count = ?, total_bytes = ? WHERE id = ?", (count, total, backup_id))
    storage.execute("UPDATE security_sessions SET has_backup = 1, updated_at = ? WHERE id = ?", (now, session_id))
    log_event(storage, session_id, "backup", "backup_created", "info",
              f"Backup created with {count} files.", details={"backup_id": backup_id, "bytes": total})
    return get_backup(storage, backup_id)


def get_backup(storage: Storage, backup_id: str) -> dict | None:
    return storage.one("SELECT * FROM backups WHERE id = ?", (backup_id,))


def list_backups(storage: Storage, session_id: str | None = None) -> list[dict]:
    if session_id:
        return storage.all("SELECT * FROM backups WHERE session_id = ? ORDER BY created_at DESC", (session_id,))
    return storage.all(
        "SELECT b.*, s.name AS session_name FROM backups b JOIN security_sessions s ON s.id = b.session_id"
        " ORDER BY b.created_at DESC LIMIT 100")


def verify_backup(storage: Storage, sandbox: Sandbox, backup_id: str) -> dict:
    backup = get_backup(storage, backup_id)
    files = storage.all("SELECT * FROM backup_files WHERE backup_id = ? ORDER BY filename", (backup_id,))
    results = []
    for f in files:
        data = sandbox.read_backup(backup["session_id"], backup_id, f["filename"])
        observed = sha256_bytes(data) if data is not None else None
        results.append({
            "filename": f["filename"], "expected_sha256": f["sha256"], "observed_sha256": observed,
            "result": "missing" if observed is None else ("match" if observed == f["sha256"] else "mismatch"),
        })
    ok = all(r["result"] == "match" for r in results) and bool(results)
    status = "verified" if ok else "corrupted"
    now = utcnow()
    storage.execute("UPDATE backups SET verification_status = ?, verified_at = ? WHERE id = ?", (status, now, backup_id))
    log_event(storage, backup["session_id"], "backup", "backup_verified" if ok else "backup_corrupted",
              "info" if ok else "high",
              f"Backup verification {'passed' if ok else 'failed'}: "
              f"{sum(r['result'] == 'match' for r in results)} of {len(results)} files match.",
              details={"backup_id": backup_id})
    return {"backup": get_backup(storage, backup_id), "files": results, "verified": ok}


def restore(storage: Storage, sandbox: Sandbox, session_id: str) -> dict:
    """Restore every document from the latest verified backup, then re-hash it."""
    # Files the attacker's decryptor already brought back are left alone.
    docs = storage.all("SELECT * FROM synthetic_documents WHERE session_id = ? AND status != 'restored' ORDER BY filename",
                       (session_id,))
    backup = storage.one("SELECT * FROM backups WHERE session_id = ? ORDER BY created_at DESC LIMIT 1", (session_id,))
    now = utcnow()
    results = []

    if not docs:
        log_event(storage, session_id, "recover", "recovery_completed", "info",
                  "Nothing left to restore: every file was already recovered.")
        update_incidents(storage, session_id, "resolved", "All files recovered.")
        return _summary(backup, results)

    if backup is None:
        for doc in docs:
            storage.execute(
                "INSERT INTO recovery_records (session_id, backup_id, document_id, original_sha256, restored_sha256, result, created_at)"
                " VALUES (?, NULL, ?, ?, NULL, 'no_backup', ?)", (session_id, doc["id"], doc["original_sha256"], now))
            storage.execute("UPDATE synthetic_documents SET status = 'unrecoverable', updated_at = ? WHERE id = ?", (now, doc["id"]))
            results.append({"filename": doc["filename"], "result": "no_backup"})
        log_event(storage, session_id, "recover", "recovery_failed", "critical",
                  "Recovery failed: no backup exists for this session.")
        update_incidents(storage, session_id, "contained", "Recovery failed because no backup was available.")
        notify(storage, session_id, "recovery", "Recovery failed",
               "No backup was taken before the simulated attack, so the synthetic documents could not be restored. "
               "This is why regular, verified, offline backups matter.")
        return _summary(backup, results)

    verification = verify_backup(storage, sandbox, backup["id"])
    by_doc = {f["document_id"]: f for f in storage.all("SELECT * FROM backup_files WHERE backup_id = ?", (backup["id"],))}
    for doc in docs:
        bf = by_doc.get(doc["id"])
        data = sandbox.read_backup(session_id, backup["id"], doc["filename"]) if bf else None
        if data is None or sha256_bytes(data) != bf["sha256"]:
            restored, result = None, "backup_invalid"
        else:
            restored = sandbox.write_document(session_id, doc["filename"], data)
            result = "restored" if restored == doc["original_sha256"] else "mismatch"
        storage.execute(
            "INSERT INTO recovery_records (session_id, backup_id, document_id, original_sha256, restored_sha256, result, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (session_id, backup["id"], doc["id"], doc["original_sha256"], restored, result, now))
        status = "restored" if result == "restored" else "unrecoverable"
        storage.execute("UPDATE synthetic_documents SET status = ?, current_sha256 = COALESCE(?, current_sha256), updated_at = ? WHERE id = ?",
                        (status, restored, now, doc["id"]))
        results.append({"filename": doc["filename"], "result": result,
                        "original_sha256": doc["original_sha256"], "restored_sha256": restored})

    restored_count = sum(r["result"] == "restored" for r in results)
    all_ok = restored_count == len(results) and verification["verified"]
    log_event(storage, session_id, "recover", "recovery_completed" if all_ok else "recovery_partial",
              "info" if all_ok else "high",
              f"Recovery restored {restored_count} of {len(results)} files; restored hashes "
              f"{'all match' if all_ok else 'do not all match'} the originals.", details={"backup_id": backup["id"]})
    update_incidents(storage, session_id, "resolved" if all_ok else "contained",
                     "All files restored from a verified backup." if all_ok else "Partial recovery.")
    notify(storage, session_id, "recovery", "Recovery completed" if all_ok else "Partial recovery",
           f"{restored_count} of {len(results)} synthetic documents were restored and verified with SHA-256.")
    return _summary(backup, results)


def _summary(backup: dict | None, results: list[dict]) -> dict:
    restored = sum(r["result"] == "restored" for r in results)
    return {
        "backup_id": backup["id"] if backup else None,
        "total": len(results),
        "restored": restored,
        "failed": len(results) - restored,
        "success_rate": round(restored / len(results), 4) if results else 0.0,
        "files": results,
    }


def recovery_records(storage: Storage, session_id: str) -> list[dict]:
    return storage.all(
        "SELECT r.*, d.filename FROM recovery_records r JOIN synthetic_documents d ON d.id = r.document_id"
        " WHERE r.session_id = ? ORDER BY r.id DESC LIMIT 500", (session_id,))
