import re

from tests.conftest import ADMIN_ID, BOB, CAROL, DAVE


# ------------------------------------------------------------------ targeting
def test_target_list_marks_eligibility(api):
    data = api.get("/api/v1/targets").get_json()
    by_email = {u["email"]: u for u in data["users"]}
    assert by_email["bob@papay.test"]["eligible"] is True
    assert by_email["admin@papay.test"]["ineligible_reason"] == "admin_account"
    assert by_email["carol@papay.test"]["ineligible_reason"] == "no_consent"
    assert by_email["dave@papay.test"]["ineligible_reason"] == "account_inactive"
    only = api.get("/api/v1/targets?eligible=1").get_json()
    assert [u["email"] for u in only["users"]] == ["bob@papay.test"]


def test_create_validates_target_with_papay(api, gateway):
    sim = api.create(BOB)
    assert re.fullmatch(r"SIM-\d{4}-001", sim["id"])
    assert sim["status"] == "created" and sim["is_simulation"] is True
    assert sim["environment"] == "Controlled Simulation"
    assert sim["target_email"] == "bob@papay.test"
    assert gateway.checks == [(BOB, ADMIN_ID)]


def test_ineligible_targets_refused(api):
    for target, reason in ((ADMIN_ID, "admin_account"), (CAROL, "no_consent"), (DAVE, "account_inactive"),
                           ("99999999-9999-9999-9999-999999999999", "not_found")):
        r = api.post("/api/v1/simulations", {"simulation_type": "phishing", "target_user_id": target})
        assert r.status_code == 409, target
        assert r.get_json()["error"]["details"]["reason"] == reason
    assert api.get("/api/v1/simulations").get_json()["total"] == 0


def test_exactly_one_target(api, gateway):
    for bad in ([BOB], f"{BOB},{CAROL}", "not-a-uuid-at-all-but-36-characters", {"id": BOB}, 42):
        r = api.post("/api/v1/simulations", {"simulation_type": "phishing", "target_user_id": bad})
        assert r.status_code == 400, bad
    r = api.post("/api/v1/simulations", {"simulation_type": "phishing", "target_user_ids": [BOB]})
    assert r.get_json()["error"]["code"] == "unknown_fields"
    assert gateway.checks == []


def test_unknown_type_and_fields_rejected(api):
    assert api.post("/api/v1/simulations", {"simulation_type": "real_ransomware", "target_user_id": BOB}).status_code == 400
    assert api.post("/api/v1/simulations", {"simulation_type": "phishing", "target_user_id": BOB, "command": "rm -rf /"}).status_code == 400


# ------------------------------------------------------------------ lifecycle
def test_full_lifecycle_in_order(api):
    sim = api.create(BOB)
    assert sim["allowed_transitions"] == ["running", "stopped"]
    api.move(sim["id"], "detected", expect=409)
    for step in ("running", "detected", "contained", "resolved"):
        sim = api.move(sim["id"], step)
        assert sim["status"] == step
    assert sim["started_at"] and sim["detected_at"] and sim["contained_at"] and sim["resolved_at"]
    assert sim["allowed_transitions"] == []
    assert [e["action"] for e in sim["timeline"] if e["action"].startswith("simulation.")] == [
        "simulation.created", "simulation.running", "simulation.detected", "simulation.contained", "simulation.resolved"]
    api.move(sim["id"], "stopped", expect=409)
    api.move(sim["id"], "running", expect=409)


def test_start_revalidates_consent(api, gateway):
    sim = api.create(BOB)
    gateway.users[BOB]["simulation_consent"] = False  # user opts out after creation
    r = api.post(f"/api/v1/simulations/{sim['id']}/transition", {"to": "running"})
    assert r.status_code == 409
    assert r.get_json()["error"]["details"]["reason"] == "no_consent"
    assert api.get(f"/api/v1/simulations/{sim['id']}").get_json()["simulation"]["status"] == "created"
    assert len(gateway.checks) == 2


def test_start_rejects_target_promoted_to_admin(api, gateway):
    sim = api.create(BOB)
    gateway.users[BOB]["role"] = "admin"
    api.move(sim["id"], "running", expect=409)


def test_stop_from_any_active_state(api):
    for steps in ([], ["running"], ["running", "detected"], ["running", "detected", "contained"]):
        sim = api.create(BOB)
        for s in steps:
            api.move(sim["id"], s)
        stopped = api.move(sim["id"], "stopped")
        assert stopped["status"] == "stopped" and stopped["stopped_at"]


def test_invalid_ids(api):
    assert api.get("/api/v1/simulations/../../etc").status_code in (400, 404)
    assert api.get("/api/v1/simulations/SIM-2026-999").status_code == 404
    assert api.get("/api/v1/simulations/DROP TABLE").status_code == 400
    assert api.post("/api/v1/simulations/SIM-2026-001/transition", {"to": "deleted"}).status_code == 400


def test_ids_are_sequential(api):
    ids = [api.create(BOB)["id"] for _ in range(3)]
    assert [int(i.rsplit("-", 1)[1]) for i in ids] == [1, 2, 3]


# ------------------------------------------------------------------ ransomware (status only)
def test_ransomware_items_are_status_records(api, services):
    sim = api.create(BOB, "ransomware")
    assert sim["ransom_amount"] == 50_000 and sim["payment_status"] == "unpaid"
    assert len(sim["affected_items"]) == 5
    assert {i["status"] for i in sim["affected_items"]} == {"unaffected"}
    sim = api.move(sim["id"], "running")
    assert {i["status"] for i in sim["affected_items"]} == {"encrypted_simulated"}
    for s in ("detected", "contained", "resolved"):
        sim = api.move(sim["id"], s)
    assert {(i["status"], i["recovered_by"]) for i in sim["affected_items"]} == {("recovered", "incident_response")}
    # Nothing but the database exists in the lab's base directory.
    files = [p.name for p in services.config.base_dir.rglob("*") if p.is_file()]
    assert all(name.startswith("simulations.sqlite3") for name in files), files


def test_ransom_amount_rules(api):
    assert api.create(BOB, "ransomware", ransom_amount=75_000)["ransom_amount"] == 75_000
    for bad in (5_000, 2_000_000, 12_345):
        r = api.post("/api/v1/simulations", {"simulation_type": "ransomware", "target_user_id": BOB, "ransom_amount": bad})
        assert r.status_code == 400, bad
    r = api.post("/api/v1/simulations", {"simulation_type": "phishing", "target_user_id": BOB, "ransom_amount": 50_000})
    assert r.status_code == 400


def test_other_types_have_no_items_or_ransom(api):
    sim = api.create(BOB, "unusual_transaction")
    assert sim["affected_items"] == [] and sim["ransom_amount"] is None and sim["payment_status"] is None
    assert sim["scenario"]["recommended_actions"]


# ------------------------------------------------------------------ dashboards
def test_stats_incidents_activity(api):
    a = api.create(BOB)
    b = api.create(BOB, "phishing")
    api.move(a["id"], "running")
    api.move(a["id"], "detected")
    api.move(b["id"], "stopped")
    stats = api.get("/api/v1/stats").get_json()
    assert stats["total_simulations"] == 2
    assert stats["active_simulations"] == 1
    assert stats["detected_simulations"] == 1
    assert stats["stopped_simulations"] == 1
    assert stats["total_incidents"] == 1
    incidents = api.get("/api/v1/incidents").get_json()["incidents"]
    assert [i["incident_id"] for i in incidents] == [a["id"]]
    actions = [e["action"] for e in api.get("/api/v1/activity").get_json()["activity"]]
    assert actions[0] == "simulation.stopped" and "admin.signed_in" in actions


def test_list_filters_and_search(api):
    a = api.create(BOB)
    api.create(BOB, "phishing")
    api.move(a["id"], "stopped")
    assert api.get("/api/v1/simulations?status=active").get_json()["total"] == 1
    assert api.get("/api/v1/simulations?status=stopped").get_json()["total"] == 1
    assert api.get("/api/v1/simulations?search=bob").get_json()["total"] == 2
    assert api.get("/api/v1/simulations?search=%25").status_code == 400
    assert api.get("/api/v1/simulations?status=deleted").status_code == 400


def test_catalogue(api):
    types = {t["id"]: t for t in api.get("/api/v1/simulation-types").get_json()["types"]}
    assert set(types) == {"suspicious_login", "phishing", "unusual_transaction", "ransomware"}
    assert types["ransomware"]["has_affected_items"] and types["ransomware"]["ransom"]["default"] == 50_000
