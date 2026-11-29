import math
import sqlite3

import pytest

from papay_lab.initial_access import SCENARIOS
from papay_lab.ransom_demand import amount_for
from papay_lab.storage import Storage


def _until_notify(api, sid, backup=True):
    api.run_until(sid, "notify", backup=backup)
    s = api.get(f"/api/v1/sessions/{sid}").get_json()["session"]
    assert s["state"] == "notified" and s["open_demand"]
    return s


def _pay(api, sid, demand_id, channel="lab", reference=None, expect=200):
    body = {"channel": channel, **({"reference": reference} if reference else {})}
    r = api.post(f"/api/v1/sessions/{sid}/demands/{demand_id}/pay", body)
    assert r.status_code == expect, r.get_json()
    return r.get_json()


def _docs(api, sid):
    return api.get(f"/api/v1/sessions/{sid}/documents").get_json()["documents"]


# -- initial access ---------------------------------------------------------------
@pytest.mark.parametrize("vector", list(SCENARIOS))
def test_each_access_scenario_is_narrative_only(api, services, vector):
    sid = api.session(count=5, access_vector=vector)["id"]
    api.step(sid, "generate")
    before = {d["filename"]: services.sandbox.read_document(sid, d["filename"]) for d in _docs(api, sid)}
    result = api.step(sid, "access")["result"]
    assert result["id"] == vector and result["red_flags"] and result["missed_detections"] and result["controls"]
    events = api.get(f"/api/v1/sessions/{sid}/events?stage=access").get_json()["events"]
    types = [e["event_type"] for e in events]
    assert types[0] == "access_scenario" and types[-1] == "initial_access"
    assert "missed_detection" in types
    # Narrative only: no document changes.
    assert {d["filename"]: services.sandbox.read_document(sid, d["filename"]) for d in _docs(api, sid)} == before
    assert api.get(f"/api/v1/sessions/{sid}").get_json()["session"]["access"]["label"] == SCENARIOS[vector]["label"]


def test_random_and_invalid_access_vectors(api):
    s = api.session(access_vector="random", seed=99)
    assert s["access_vector"] in SCENARIOS
    assert api.post("/api/v1/sessions", {"name": "Bad vector", "document_count": 5, "access_vector": "usb_drop"}).status_code == 400
    meta = api.get("/api/v1/meta").get_json()
    assert {m["id"] for m in meta["access_scenarios"]} == set(SCENARIOS)
    assert {m["id"] for m in meta["attacker_responses"]} == {"decryptor_works", "partial", "no_response", "re_extortion"}


# -- demands & outcomes ----------------------------------------------------------------
def test_demand_amount_rules():
    assert amount_for(1) == 50_000 and amount_for(12) == 300_000
    assert amount_for(10_000) == 5_000_000 and amount_for(12, 2) == 600_000


def test_decryptor_works_restores_everything_and_recovery_has_nothing_left(api, services):
    s = api.session(count=8, attacker_response="decryptor_works")
    sid = s["id"]
    s = _until_notify(api, sid, backup=False)
    originals = {d["filename"]: d["original_sha256"] for d in _docs(api, sid)}
    out = _pay(api, sid, s["open_demand"]["id"])
    assert out["outcome"] == "decryptor_works" and out["restored"] == 8 and out["total_locked"] == 8
    assert out["demand"]["status"] == "paid" and out["demand"]["payment_verified"] is True
    for d in _docs(api, sid):
        assert d["status"] == "restored"
        assert services.sandbox.hash_document(sid, d["filename"]) == originals[d["filename"]]
    rec = api.step(sid, "recover")["result"]
    assert rec["total"] == 0
    assert api.get(f"/api/v1/sessions/{sid}/incidents").get_json()["incidents"][0]["status"] == "resolved"
    pvr = api.get(f"/api/v1/sessions/{sid}/demands").get_json()
    assert pvr["paid"] and pvr["restored_by_decryptor"] == 8 and pvr["restored_by_backup"] == 0
    # The LAB channel also leaves a confirmed fictional payment.
    pays = api.get("/api/v1/payments").get_json()["payments"]
    assert pays[0]["status"] == "confirmed" and pays[0]["amount"] == out["demand"]["amount"]


def test_partial_decryptor_then_backup_restores_the_rest(api):
    sid = api.session(count=10, attacker_response="partial")["id"]
    s = _until_notify(api, sid, backup=True)
    out = _pay(api, sid, s["open_demand"]["id"])
    assert out["outcome"] == "partial" and out["restored"] == math.ceil(10 * 0.6)
    assert sum(d["status"] == "locked" for d in _docs(api, sid)) == 10 - out["restored"]
    rec = api.step(sid, "recover")["result"]
    assert rec["restored"] == 10 - out["restored"] and rec["success_rate"] == 1.0
    pvr = api.get(f"/api/v1/sessions/{sid}/demands").get_json()
    assert pvr["restored_by_decryptor"] + pvr["restored_by_backup"] == 10 and pvr["not_recovered"] == 0


def test_no_response_without_backup_loses_everything(api):
    sid = api.session(count=6, attacker_response="no_response")["id"]
    s = _until_notify(api, sid, backup=False)
    out = _pay(api, sid, s["open_demand"]["id"])
    assert out["outcome"] == "no_response" and out["restored"] == 0
    api.step(sid, "recover")
    st = api.get(f"/api/v1/sessions/{sid}").get_json()["session"]["stats"]
    assert st["unrecoverable"] == 6 and st["restored"] == 0
    notes = api.get(f"/api/v1/notifications?session_id={sid}").get_json()["notifications"]
    assert any(n["title"] == "No decryptor received" for n in notes)


def test_re_extortion_then_second_payment(api):
    sid = api.session(count=6, attacker_response="re_extortion")["id"]
    s = _until_notify(api, sid, backup=False)
    first = _pay(api, sid, s["open_demand"]["id"])
    assert first["outcome"] == "re_extortion" and first["restored"] == 0
    nd = first["next_demand"]
    assert nd["round"] == 2 and nd["amount"] == 2 * first["demand"]["amount"] and nd["status"] == "open"
    assert first["session"]["open_demand"]["id"] == nd["id"]
    second = _pay(api, sid, nd["id"])
    assert second["outcome"] == "partial" and second["restored"] == math.ceil(6 * 0.6)
    pvr = api.get(f"/api/v1/sessions/{sid}/demands").get_json()
    assert pvr["total_paid"] == first["demand"]["amount"] + nd["amount"] and len(pvr["demands"]) == 2


def test_random_response_is_hidden_until_paid(api):
    s = api.session(count=5, attacker_response="random", seed=1234)
    assert s["attacker_response"] == "hidden" and s["attacker_response_label"] == "Random (hidden)"
    s = _until_notify(api, s["id"], backup=False)
    out = _pay(api, s["id"], s["open_demand"]["id"])
    assert out["session"]["attacker_response"] in ("decryptor_works", "partial", "no_response", "re_extortion")


# -- papay channel, decisions and validation ------------------------------------------
def test_papay_channel_records_unverified_reference(api):
    sid = api.session(count=5, name="Papay channel")["id"]
    s = _until_notify(api, sid, backup=False)
    did = s["open_demand"]["id"]
    for bad in (None, "not-a-code", "QR261129abcdef0123", "TU261129ABCDEF0123"):
        r = api.post(f"/api/v1/sessions/{sid}/demands/{did}/pay", {"channel": "papay", **({"reference": bad} if bad else {})})
        assert r.status_code == 400, bad
    out = _pay(api, sid, did, "papay", "QR261129ABCDEF0123")
    assert out["demand"]["channel"] == "papay" and out["demand"]["payment_verified"] is False
    assert "not verified" in out["demand"]["note"]
    # The same Papay transaction can't be reused for another demand.
    sid2 = api.session(count=5, name="Second papay")["id"]
    s2 = _until_notify(api, sid2, backup=False)
    r = api.post(f"/api/v1/sessions/{sid2}/demands/{s2['open_demand']['id']}/pay",
                 {"channel": "papay", "reference": "QR261129ABCDEF0123"})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "reference_used"


def test_decline_and_state_rules(api):
    sid = api.session(count=5)["id"]
    s = _until_notify(api, sid, backup=True)
    did = s["open_demand"]["id"]
    assert api.post(f"/api/v1/sessions/{sid}/demands/{did}/pay", {"channel": "bitcoin"}).status_code == 400
    assert api.post(f"/api/v1/sessions/{sid}/demands/{did}/pay", {"channel": "lab", "extra": 1}).status_code == 400
    d = api.post(f"/api/v1/sessions/{sid}/demands/{did}/decline").get_json()["demand"]
    assert d["status"] == "declined"
    assert api.post(f"/api/v1/sessions/{sid}/demands/{did}/pay", {"channel": "lab"}).status_code == 409
    assert api.post(f"/api/v1/sessions/{sid}/demands/{'f' * 32}/pay", {"channel": "lab"}).status_code == 404
    api.step(sid, "recover")
    assert api.get(f"/api/v1/sessions/{sid}").get_json()["session"]["open_demand"] is None


def test_recovery_closes_open_demand_and_stats(api):
    sid = api.session(count=5, attacker_response="decryptor_works")["id"]
    _until_notify(api, sid, backup=True)
    api.step(sid, "recover")
    d = api.get(f"/api/v1/sessions/{sid}/demands").get_json()["demands"][0]
    assert d["status"] == "declined" and "without paying" in d["note"]
    sid2 = api.session(count=5, name="Payer", attacker_response="decryptor_works")["id"]
    s2 = _until_notify(api, sid2, backup=False)
    _pay(api, sid2, s2["open_demand"]["id"])
    stats = api.get("/api/v1/stats").get_json()
    assert stats["ransom"]["sessions_paid"] == 1 and stats["ransom"]["files_from_decryptor"] == 5
    rep = api.get(f"/api/v1/reports/{sid2}.json").get_json()
    assert rep["initial_access"]["id"] == "phishing_attachment" and rep["pay_vs_restore"]["paid"] is True


def test_existing_lab_database_is_upgraded(tmp_path):
    db = tmp_path / "old.sqlite3"
    con = sqlite3.connect(db)
    con.executescript("""
      CREATE TABLE security_sessions (id TEXT PRIMARY KEY, name TEXT NOT NULL, seed INTEGER NOT NULL,
        document_count INTEGER NOT NULL, state TEXT NOT NULL, has_backup INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL, completed_at TEXT);
      CREATE TABLE recovery_records (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
        backup_id TEXT, document_id TEXT NOT NULL, original_sha256 TEXT NOT NULL, restored_sha256 TEXT,
        result TEXT NOT NULL, created_at TEXT NOT NULL);
      INSERT INTO security_sessions VALUES ('a', 'old', 1, 5, 'recovered', 1, 'x', 'x', NULL);
    """)
    con.close()
    st = Storage(db)
    cols = {r["name"] for r in st.all("PRAGMA table_info(security_sessions)")}
    assert {"access_vector", "attacker_response", "response_random"} <= cols
    assert "source" in {r["name"] for r in st.all("PRAGMA table_info(recovery_records)")}
    assert st.one("SELECT name FROM security_sessions WHERE id = 'a'")["name"] == "old"
    st.close()
