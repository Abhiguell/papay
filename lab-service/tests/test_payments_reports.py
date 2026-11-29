import csv
import io
import json
import re

from papay_lab.reporting import _safe_cell


def test_mock_payment_lifecycle(api):
    sid = api.session(count=5)["id"]
    r = api.post("/api/v1/payments", {"recipient": "Exercise Recipient 01 (fictional)", "amount": 750,
                                      "note": "Training demo", "session_id": sid})
    assert r.status_code == 201
    p = r.get_json()["payment"]
    assert re.match(r"^PLAB-\d{6}-[A-F0-9]{6}$", p["reference"])
    assert p["status"] == "pending" and p["currency"] == "LAB"

    ok = api.post(f"/api/v1/payments/{p['reference']}/confirm").get_json()["payment"]
    assert ok["status"] == "confirmed"
    again = api.post(f"/api/v1/payments/{p['reference']}/fail")
    assert again.status_code == 409 and again.get_json()["error"]["code"] == "invalid_transition"

    p2 = api.post("/api/v1/payments", {"recipient": "Another Persona", "amount": 10}).get_json()["payment"]
    assert api.post(f"/api/v1/payments/{p2['reference']}/fail").get_json()["payment"]["status"] == "failed"

    data = api.get("/api/v1/payments").get_json()
    assert len(data["payments"]) == 2
    assert data["stats"]["confirmed"] == {"count": 1, "amount": 750}
    assert data["stats"]["failed"]["count"] == 1

    events = api.get(f"/api/v1/sessions/{sid}/events?stage=payment").get_json()["events"]
    assert any("does not restore files" in e["message"] for e in events)


def test_mock_payment_validation(api):
    bad = [
        {"recipient": "Valid Name", "amount": 0},
        {"recipient": "Valid Name", "amount": 2_000_000},
        {"recipient": "Valid Name", "amount": "100"},
        {"recipient": "Valid Name", "amount": 1.5},
        {"recipient": "<img src=x>", "amount": 10},
        {"recipient": "Valid Name", "amount": 10, "iban": "DE00"},
        {"recipient": "Valid Name", "amount": 10, "session_id": "../../etc"},
    ]
    for body in bad:
        assert api.post("/api/v1/payments", body).status_code == 400, body
    r = api.post("/api/v1/payments", {"recipient": "Valid Name", "amount": 10, "session_id": "d" * 32})
    assert r.status_code == 404
    assert api.post("/api/v1/payments/not-a-ref/confirm").status_code == 400
    assert api.post("/api/v1/payments/PLAB-261129-ABCDEF/confirm").status_code == 404
    assert api.post("/api/v1/payments/PLAB-261129-ABCDEF/refund").status_code == 404


def test_overview_stats(api):
    sid = api.session(count=6)["id"]
    api.run_until(sid, "recover", backup=True)
    api.session(name="Idle session")
    s = api.get("/api/v1/stats").get_json()
    assert s["total_sessions"] == 2
    assert s["affected_files"] == 6
    assert s["active_incidents"] == 0
    assert s["detections"] >= 8  # 6 integrity violations + marker + mass modification
    assert s["recovery"] == {"attempted": 6, "restored": 6, "success_rate": 1.0}
    assert s["sessions_by_state"] == {"recovered": 1, "created": 1}
    assert s["events_by_severity"]["critical"] >= 1
    assert s["recent_events"] and len(s["sessions"]) == 2


def test_session_reports_json_and_csv(api):
    sid = api.session(count=6)["id"]
    api.run_until(sid, "recover")
    rep = api.get(f"/api/v1/reports/{sid}.json").get_json()
    for key in ("session", "incident_summary", "file_integrity", "detection_statistics", "recovery", "timeline", "disclaimer"):
        assert key in rep
    assert rep["recovery"]["success_rate"] == 1.0

    dl = api.get(f"/api/v1/reports/{sid}.json?download=1")
    assert "attachment" in dl.headers["Content-Disposition"]
    assert json.loads(dl.data)["session"]["id"] == sid

    docs = api.get(f"/api/v1/reports/{sid}/documents.csv")
    assert docs.mimetype == "text/csv"
    rows = list(csv.DictReader(io.StringIO(docs.data.decode())))
    assert len(rows) == 6 and all(r["recovery_result"] == "restored" for r in rows)
    assert all(r["original_sha256"] == r["restored_sha256"] for r in rows)

    events = list(csv.DictReader(io.StringIO(api.get(f"/api/v1/reports/{sid}/events.csv").data.decode())))
    assert any(r["event_type"] == "mass_modification" for r in events)
    assert api.get(f"/api/v1/reports/{sid}/secrets.csv").status_code == 404

    summary = list(csv.DictReader(io.StringIO(api.get("/api/v1/reports/summary.csv").data.decode())))
    assert summary[0]["session_id"] == sid and summary[0]["restored"] == "6"
    assert "overview" in json.loads(api.get("/api/v1/reports/summary.json").data)


def test_csv_formula_injection_is_neutralised():
    assert _safe_cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert _safe_cell("+1") == "'+1" and _safe_cell("@SUM") == "'@SUM" and _safe_cell("-2") == "'-2"
    assert _safe_cell("normal") == "normal" and _safe_cell(None) == ""


def test_notifications_and_read(api):
    sid = api.session(count=5)["id"]
    api.run_until(sid, "notify")
    notes = api.get(f"/api/v1/notifications?session_id={sid}").get_json()["notifications"]
    kinds = {n["kind"] for n in notes}
    assert {"alert", "ransom_notice"} <= kinds
    nid = notes[0]["id"]
    assert api.post(f"/api/v1/notifications/{nid}/read").status_code == 200
    assert api.post(f"/api/v1/notifications/{'e' * 32}/read").status_code == 404
    assert api.get("/api/v1/notifications?session_id=bad").status_code == 400
