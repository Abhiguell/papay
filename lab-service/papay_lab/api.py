"""HTTP API (/api/v1). Every endpoint except health and sign-in requires an
admin session (see security.py)."""
from __future__ import annotations

import csv
import io
import json

from flask import Blueprint, Response, current_app, g, jsonify, request

from . import scenarios
from .engine import ACTIVE, FINAL, Admin
from .errors import LabError
from .validation import NOTE_RE, Field, json_body, query_int, query_search

bp = Blueprint("api", __name__, url_prefix="/api/v1")


def _svc():
    return current_app.extensions["lab"]


# ------------------------------------------------------------------ session
@bp.get("/health")
def health():
    return jsonify({"status": "ok", "service": "papay-security-lab", "mode": "status-only simulation"})


@bp.post("/session")
def sign_in():
    body = json_body({"access_token": Field(str, min=20, max=4096)})
    info = _svc().gateway.verify_admin(body["access_token"]) or {}
    if not info.get("is_admin"):
        raise LabError(403, "not_admin", "Only active Papay admins can use the Security Lab.")
    admin = Admin(id=info["id"], email=info.get("email", ""), name=info.get("full_name", ""))
    token, ttl = current_app.extensions["lab_sessions"].issue(admin)
    _svc().engine.log(None, admin.email, "admin.signed_in", "info", f"{admin.email} signed in to the Security Lab.")
    return jsonify({"token": token, "expires_in": ttl, "admin": admin.__dict__})


@bp.delete("/session")
def sign_out():
    current_app.extensions["lab_sessions"].revoke(g.lab_token)
    return jsonify({"ok": True})


@bp.get("/me")
def me():
    return jsonify({"admin": g.admin.__dict__})


# ------------------------------------------------------------------ catalogue & targets
@bp.get("/simulation-types")
def simulation_types():
    return jsonify({"types": scenarios.catalogue()})


@bp.get("/targets")
def targets():
    data = _svc().gateway.list_targets(
        query_search(), request.args.get("eligible") == "1", query_int("limit", 25, 1, 100), query_int("offset", 0, 0, 100_000))
    return jsonify(data or {"total": 0, "users": []})


# ------------------------------------------------------------------ simulations
@bp.get("/stats")
def stats():
    return jsonify(_svc().engine.stats())


@bp.get("/simulations")
def list_simulations():
    status = request.args.get("status") or None
    if status and status not in (*ACTIVE, *FINAL, "active"):
        raise LabError(400, "invalid_query", "Unknown status filter.")
    return jsonify(_svc().engine.list(status, query_search(), query_int("limit", 50, 1, 200), query_int("offset", 0, 0, 100_000)))


@bp.post("/simulations")
def create_simulation():
    body = json_body({
        "simulation_type": Field(str, choices=scenarios.TYPES),
        "target_user_id": Field(str, min=36, max=36),
        "severity": Field(str, required=False, choices=("low", "medium", "high", "critical")),
        "ransom_amount": Field(int, required=False, min=1, max=10_000_000),
        "note": Field(str, required=False, max=200, pattern=NOTE_RE),
    })
    sim = _svc().engine.create(g.admin, body["simulation_type"], body["target_user_id"], body["severity"],
                               body["ransom_amount"], body["note"])
    return jsonify({"simulation": sim}), 201


@bp.get("/simulations/<sim_id>")
def get_simulation(sim_id):
    engine = _svc().engine
    sim = engine.get(sim_id)  # validates the ID first
    if sim["simulation_type"] == "ransomware" and sim["payment_status"] == "unpaid":
        try:
            if engine.sync_payments([sim_id]):
                sim = engine.get(sim_id)
        except LabError:
            pass  # payment read-back is best effort; the background loop retries
    return jsonify({"simulation": sim})


@bp.post("/simulations/<sim_id>/deliveries/retry")
def retry_delivery(sim_id):
    return jsonify({"simulation": _svc().engine.retry(g.admin, sim_id)})


@bp.get("/deliveries")
def deliveries():
    status = request.args.get("status") or None
    if status and status not in ("pending", "delivered", "failed", "rejected"):
        raise LabError(400, "invalid_query", "Unknown delivery status.")
    return jsonify({"deliveries": _svc().engine.deliveries(status, query_int("limit", 100, 1, 500))})


@bp.post("/simulations/<sim_id>/transition")
def transition(sim_id):
    body = json_body({"to": Field(str, choices=("running", "detected", "contained", "resolved", "stopped"))})
    return jsonify({"simulation": _svc().engine.transition(g.admin, sim_id, body["to"])})


@bp.get("/incidents")
def incidents():
    return jsonify({"incidents": _svc().engine.incidents(query_int("limit", 100, 1, 500))})


@bp.get("/activity")
def activity():
    before = request.args.get("before")
    return jsonify({"activity": _svc().engine.activity(query_int("limit", 50, 1, 200), int(before) if before and before.isdigit() else None)})


# ------------------------------------------------------------------ reports
REPORT_FIELDS = ("simulation_id", "simulation_type", "title", "severity", "target_user_id", "target_email",
                 "created_by", "created_at", "start_time", "detection_time", "end_time", "final_status",
                 "event_delivery_status", "payment_status", "environment")


def _report_rows() -> list[dict]:
    rows = _svc().storage.all("SELECT * FROM simulations ORDER BY year, seq")
    return [{
        "simulation_id": r["id"], "simulation_type": r["simulation_type"], "title": r["title"], "severity": r["severity"],
        "target_user_id": r["target_user_id"], "target_email": r["target_email"], "created_by": r["created_by_email"],
        "created_at": r["created_at"], "start_time": r["started_at"], "detection_time": r["detected_at"],
        "end_time": r["resolved_at"] or r["stopped_at"], "final_status": r["status"],
        "event_delivery_status": r["delivery_status"], "payment_status": r["payment_status"], "environment": r["environment"],
    } for r in rows]


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    # Neutralise spreadsheet formula injection.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _download(body: str, filename: str, mimetype: str) -> Response:
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@bp.get("/reports/simulations.json")
def report_json():
    payload = {"report": "Papay Security Lab simulation report", "environment": "Controlled Simulation",
               "generated_by": g.admin.email, "simulations": _report_rows()}
    return _download(json.dumps(payload, indent=2), "papay-security-lab-report.json", "application/json")


@bp.get("/reports/simulations.csv")
def report_csv():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(REPORT_FIELDS)
    for row in _report_rows():
        writer.writerow([_csv_safe(row[f]) for f in REPORT_FIELDS])
    return _download(out.getvalue(), "papay-security-lab-report.csv", "text/csv")
