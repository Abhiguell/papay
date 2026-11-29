"""HTTP API (``/api/v1``) for the Papay Security Lab frontend."""
from __future__ import annotations

import json

from flask import Blueprint, Response, current_app, g, jsonify, request

from .. import (file_monitor, incident_manager, initial_access, mock_payment, notification_manager, ransom_demand,
               recovery_manager, reporting)
from ..mock_payment import FICTIONAL_RECIPIENTS
from ..security import ApiError
from ..simulation_engine import STEP_LABELS, STEPS
from ..storage import utcnow
from .validation import HEX32, NAME_RE, NOTE_RE, PAYMENT_REF_RE, Field, hex_id, json_body, query_int

bp = Blueprint("api", __name__, url_prefix="/api/v1")
VERSION = "1.0.0"


def _svc():
    return current_app.extensions["lab"]


def _session_or_404(session_id: str) -> dict:
    s = _svc().engine.get_session(hex_id(session_id, "session id"))
    if not s:
        raise ApiError(404, "not_found", "Simulation session not found.")
    return s


# -- service -------------------------------------------------------------------
@bp.get("/health")
def health():
    return jsonify({"status": "ok", "service": "papay-security-lab", "version": VERSION, "time": utcnow()})


@bp.post("/pair")
def pair():
    body = json_body({"code": Field(str, min=4, max=32)})
    if not current_app.extensions["lab_pairing"].check(body["code"]):
        raise ApiError(401, "pairing_failed", "Pairing code is incorrect.")
    token, ttl = current_app.extensions["lab_tokens"].issue()
    return jsonify({"token": token, "expires_in": ttl})


@bp.post("/unpair")
def unpair():
    current_app.extensions["lab_tokens"].revoke(g.lab_token)
    return jsonify({"ok": True})


@bp.get("/meta")
def meta():
    cfg = _svc().config
    return jsonify({
        "version": VERSION,
        "steps": [{"id": s, "label": STEP_LABELS[s]} for s in STEPS],
        "backup_label": STEP_LABELS["backup"],
        "limits": {"min_documents": cfg.min_documents, "max_documents": cfg.max_documents},
        "fictional_recipients": list(FICTIONAL_RECIPIENTS),
        "access_scenarios": [{"id": k, "label": v["label"], "summary": v["summary"]}
                             for k, v in initial_access.SCENARIOS.items()],
        "attacker_responses": [{"id": k, "label": v} for k, v in ransom_demand.RESPONSES.items()],
    })


@bp.get("/stats")
def stats():
    return jsonify(reporting.overview(_svc().storage))


# -- sessions ------------------------------------------------------------------
@bp.get("/sessions")
def list_sessions():
    return jsonify({"sessions": _svc().engine.list_sessions()})


@bp.post("/sessions")
def create_session():
    cfg = _svc().config
    body = json_body({
        "name": Field(str, min=3, max=60, pattern=NAME_RE),
        "document_count": Field(int, min=cfg.min_documents, max=cfg.max_documents),
        "seed": Field(int, required=False, min=0, max=999_999),
        "access_vector": Field(str, required=False, choices=initial_access.CHOICES),
        "attacker_response": Field(str, required=False, choices=ransom_demand.RESPONSE_CHOICES),
    })
    session = _svc().engine.create_session(
        body["name"], body["document_count"], body["seed"],
        body["access_vector"] or "phishing_attachment", body["attacker_response"] or "decryptor_works")
    return jsonify({"session": session}), 201


@bp.get("/sessions/<session_id>")
def get_session(session_id):
    return jsonify({"session": _session_or_404(session_id)})


@bp.delete("/sessions/<session_id>")
def delete_session(session_id):
    _session_or_404(session_id)
    _svc().engine.delete_session(session_id)
    return jsonify({"deleted": session_id})


@bp.post("/sessions/<session_id>/steps/<step>")
def run_step(session_id, step):
    _session_or_404(session_id)
    if step != "backup" and step not in STEPS:
        raise ApiError(400, "unknown_step", "Unknown simulation step.")
    return jsonify(_svc().engine.run_step(session_id, step))


@bp.get("/sessions/<session_id>/documents")
def documents(session_id):
    _session_or_404(session_id)
    return jsonify({"documents": _svc().engine.documents(session_id)})


@bp.get("/sessions/<session_id>/documents/<document_id>")
def document_preview(session_id, document_id):
    _session_or_404(session_id)
    preview = _svc().engine.document_preview(session_id, hex_id(document_id, "document id"))
    if not preview:
        raise ApiError(404, "not_found", "Document not found in this session.")
    return jsonify(preview)


@bp.get("/sessions/<session_id>/events")
def events(session_id):
    _session_or_404(session_id)
    limit = query_int("limit", 300, 1, 2000)
    stage = request.args.get("stage")
    if stage and stage not in (*STEPS, "backup", "session", "monitor", "payment", "access"):
        raise ApiError(400, "invalid_query", "Unknown stage filter.")
    return jsonify({"events": incident_manager.timeline(_svc().storage, session_id, limit, stage)})


@bp.get("/sessions/<session_id>/incidents")
def incidents(session_id):
    _session_or_404(session_id)
    return jsonify({"incidents": incident_manager.list_incidents(_svc().storage, session_id)})


@bp.get("/incidents")
def all_incidents():
    return jsonify({"incidents": incident_manager.list_incidents(_svc().storage)})


# -- ransom demand ------------------------------------------------------------------
@bp.get("/sessions/<session_id>/demands")
def demands(session_id):
    _session_or_404(session_id)
    return jsonify(ransom_demand.summary(_svc().storage, session_id))


@bp.post("/sessions/<session_id>/demands/<demand_id>/decline")
def decline_demand(session_id, demand_id):
    _session_or_404(session_id)
    json_body({})
    demand = ransom_demand.decline(_svc().storage, session_id, hex_id(demand_id, "demand id"))
    return jsonify({"demand": demand})


@bp.post("/sessions/<session_id>/demands/<demand_id>/pay")
def pay_demand(session_id, demand_id):
    _session_or_404(session_id)
    body = json_body({
        "channel": Field(str, choices=("lab", "papay")),
        "reference": Field(str, required=False, min=8, max=40),
    })
    svc = _svc()
    result = ransom_demand.pay(svc.storage, svc.sandbox, session_id, hex_id(demand_id, "demand id"),
                               body["channel"], body["reference"])
    result["session"] = svc.engine.get_session(session_id)
    return jsonify(result)


# -- file integrity --------------------------------------------------------------
@bp.post("/sessions/<session_id>/scan")
def scan(session_id):
    s = _session_or_404(session_id)
    if s["state"] == "created":
        raise ApiError(409, "nothing_to_scan", "Generate documents before scanning.")
    svc = _svc()
    with svc.storage.transaction():
        result = file_monitor.scan(svc.storage, svc.sandbox, session_id)
    return jsonify(result)


@bp.get("/sessions/<session_id>/integrity")
def integrity(session_id):
    _session_or_404(session_id)
    st = _svc().storage
    return jsonify({"latest": file_monitor.latest_records(st, session_id), "scans": file_monitor.scan_history(st, session_id)})


# -- notifications ---------------------------------------------------------------
@bp.get("/notifications")
def notifications():
    sid = request.args.get("session_id")
    if sid:
        hex_id(sid, "session id")
    return jsonify({"notifications": notification_manager.list_notifications(_svc().storage, sid)})


@bp.post("/notifications/<notification_id>/read")
def notification_read(notification_id):
    if not notification_manager.mark_read(_svc().storage, hex_id(notification_id, "notification id")):
        raise ApiError(404, "not_found", "Notification not found.")
    return jsonify({"ok": True})


# -- backups & recovery ------------------------------------------------------------
@bp.get("/backups")
def backups():
    sid = request.args.get("session_id")
    if sid:
        hex_id(sid, "session id")
    return jsonify({"backups": recovery_manager.list_backups(_svc().storage, sid)})


@bp.post("/backups/<backup_id>/verify")
def verify_backup(backup_id):
    svc = _svc()
    if not recovery_manager.get_backup(svc.storage, hex_id(backup_id, "backup id")):
        raise ApiError(404, "not_found", "Backup not found.")
    with svc.storage.transaction():
        result = recovery_manager.verify_backup(svc.storage, svc.sandbox, backup_id)
    return jsonify(result)


@bp.get("/sessions/<session_id>/recovery")
def recovery(session_id):
    _session_or_404(session_id)
    return jsonify({"records": recovery_manager.recovery_records(_svc().storage, session_id)})


# -- mock payments -------------------------------------------------------------------
@bp.get("/payments")
def payments():
    limit = query_int("limit", 100, 1, 500)
    return jsonify({"payments": mock_payment.history(_svc().storage, limit), "stats": mock_payment.stats(_svc().storage)})


@bp.post("/payments")
def create_payment():
    body = json_body({
        "recipient": Field(str, min=3, max=60, pattern=NAME_RE),
        "amount": Field(int, min=1, max=1_000_000),
        "note": Field(str, required=False, min=0, max=120, pattern=NOTE_RE),
        "session_id": Field(str, required=False, pattern=HEX32),
    })
    if body["session_id"]:
        _session_or_404(body["session_id"])
    payment = mock_payment.create(_svc().storage, body["recipient"], body["amount"], body["note"] or None, body["session_id"])
    return jsonify({"payment": payment}), 201


@bp.post("/payments/<reference>/<action>")
def payment_action(reference, action):
    if not PAYMENT_REF_RE.match(reference or ""):
        raise ApiError(400, "invalid_reference", "Invalid payment reference.")
    if action not in ("confirm", "fail"):
        raise ApiError(404, "not_found", "Unknown payment action.")
    status = "confirmed" if action == "confirm" else "failed"
    return jsonify({"payment": mock_payment.transition(_svc().storage, reference, status)})


# -- reports ---------------------------------------------------------------------------
def _download(body: str, filename: str, mimetype: str) -> Response:
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@bp.get("/reports/summary.json")
def report_summary_json():
    svc = _svc()
    data = {"report_version": reporting.REPORT_VERSION, "overview": reporting.overview(svc.storage),
            "sessions": svc.engine.list_sessions()}
    return _download(json.dumps(data, indent=2), "papay-lab-summary.json", "application/json")


@bp.get("/reports/summary.csv")
def report_summary_csv():
    svc = _svc()
    return _download(reporting.summary_csv(svc.storage, svc.engine), "papay-lab-summary.csv", "text/csv")


@bp.get("/reports/<session_id>.json")
def report_json(session_id):
    s = _session_or_404(session_id)
    svc = _svc()
    data = reporting.session_report(svc.storage, svc.engine, session_id)
    if request.args.get("download") == "1":
        return _download(json.dumps(data, indent=2), f"papay-lab-{s['id'][:8]}.json", "application/json")
    return jsonify(data)


@bp.get("/reports/<session_id>/<kind>.csv")
def report_csv(session_id, kind):
    s = _session_or_404(session_id)
    svc = _svc()
    if kind == "documents":
        body = reporting.documents_csv(svc.storage, svc.engine, session_id)
    elif kind == "events":
        body = reporting.events_csv(svc.storage, session_id)
    else:
        raise ApiError(404, "not_found", "Unknown report type.")
    return _download(body, f"papay-lab-{s['id'][:8]}-{kind}.csv", "text/csv")
