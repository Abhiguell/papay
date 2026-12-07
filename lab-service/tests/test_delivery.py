from tests.conftest import BOB


def start(api, sim_type="ransomware"):
    sim = api.create(BOB, sim_type)
    return api.move(sim["id"], "running")


def test_start_delivers_event_to_the_target(api, gateway):
    sim = start(api)
    assert sim["delivery_status"] == "delivered"
    event = gateway.events[sim["id"]]
    assert event["user_id"] == BOB
    assert event["status"] == "detected"
    assert event["ransom_amount"] == 50_000
    assert [i["name"] for i in event["affected_items"]][0] == "Laporan_Keuangan_Q3.xlsx"
    assert set(event["details"]) == {"what_happened", "why_alert", "red_flags", "recommended_actions"}
    assert [d["kind"] for d in sim["deliveries"]] == ["create"]


def test_created_but_not_started_sends_nothing(api, gateway):
    sim = api.create(BOB)
    api.move(sim["id"], "stopped")
    assert gateway.deliveries == []
    assert api.get(f"/api/v1/simulations/{sim['id']}").get_json()["simulation"]["delivery_status"] == "not_sent"


def test_lifecycle_steps_are_synced(api, gateway):
    sim = start(api, "phishing")
    for step in ("detected", "contained", "resolved"):
        sim = api.move(sim["id"], step)
    assert gateway.events[sim["id"]]["status"] == "resolved"
    assert [(d["kind"], d["status"]) for d in sim["deliveries"]] == [
        ("create", "delivered"), ("status:detected", "delivered"), ("status:contained", "delivered"), ("status:resolved", "delivered")]


def test_failed_delivery_is_logged_and_retry_does_not_duplicate(api, gateway):
    gateway.delivery_down = True
    sim = start(api)
    assert sim["status"] == "running", "simulation still starts while Papay is unreachable"
    assert sim["delivery_status"] == "failed"
    d = sim["deliveries"][0]
    assert d["status"] == "failed" and d["attempts"] == 1 and "unreachable" in d["last_error"]
    failed = api.get("/api/v1/deliveries?status=failed").get_json()["deliveries"]
    assert [f["simulation_id"] for f in failed] == [sim["id"]]
    assert any(a["action"] == "delivery.failed" for a in sim["timeline"])

    # A status change queued meanwhile waits for the incident to exist.
    sim = api.move(sim["id"], "detected")
    assert [d["status"] for d in sim["deliveries"]] == ["failed", "pending"]

    gateway.delivery_down = False
    sim = api.post(f"/api/v1/simulations/{sim['id']}/deliveries/retry").get_json()["simulation"]
    assert sim["delivery_status"] == "delivered"
    assert [d["status"] for d in sim["deliveries"]] == ["delivered", "delivered"]
    # The failed attempt never reached Papay; the retry created exactly one incident.
    assert len([e for e in gateway.deliveries if e["incident_id"] == sim["id"]]) == 1
    assert len(gateway.events) == 1
    assert api.post(f"/api/v1/simulations/{sim['id']}/deliveries/retry").status_code == 409


def test_redelivery_after_lost_response_is_idempotent(api, gateway, services):
    sim = start(api)
    services.storage.execute("UPDATE event_deliveries SET status = 'failed' WHERE simulation_id = ?", (sim["id"],))
    sim = api.post(f"/api/v1/simulations/{sim['id']}/deliveries/retry").get_json()["simulation"]
    assert sim["deliveries"][0]["status"] == "delivered"
    assert len(gateway.events) == 1
    assert any("idempotent" in a["message"] for a in sim["timeline"])


def test_background_retry_respects_backoff(api, gateway, services):
    gateway.delivery_down = True
    sim = start(api)
    gateway.delivery_down = False
    assert services.engine.deliver_pending(due_only=True) == 0, "not due yet (30 s backoff)"
    services.storage.execute("UPDATE event_deliveries SET next_attempt_at = '2000-01-01T00:00:00.000Z'")
    assert services.engine.deliver_pending(due_only=True) == 1
    assert api.get(f"/api/v1/simulations/{sim['id']}").get_json()["simulation"]["delivery_status"] == "delivered"


def test_consent_revoked_before_delivery_is_rejected_not_retried(api, gateway, services):
    sim = api.create(BOB)
    # Eligible at the start check, but revoked before the event reaches Papay.
    real_check = gateway.check_target

    def check_then_revoke(user_id, admin_id):
        out = real_check(user_id, admin_id)
        gateway.users[BOB]["simulation_consent"] = False
        return out

    gateway.check_target = check_then_revoke
    sim = api.move(sim["id"], "running")
    assert sim["delivery_status"] == "rejected"
    assert "target_ineligible" in sim["deliveries"][0]["last_error"]
    assert gateway.events == {}
    sim = api.move(sim["id"], "detected")
    assert sim["deliveries"][1]["status"] == "rejected", "no status sync for an incident Papay never accepted"
    assert services.engine.deliver_pending() == 0


def test_payment_read_back_marks_documents_recovered(api, gateway):
    sim = start(api)
    gateway.user_pays(sim["id"])
    sim = api.get(f"/api/v1/simulations/{sim['id']}").get_json()["simulation"]
    assert sim["payment_status"] == "paid" and sim["paid_at"]
    assert {(i["status"], i["recovered_by"]) for i in sim["affected_items"]} == {("recovered", "ransom_payment")}
    assert any(a["action"] == "payment.paid" for a in sim["timeline"])
    report = api.get("/api/v1/reports/simulations.json").get_json()
    assert report["simulations"][0]["payment_status"] == "paid"


def test_payment_read_back_tolerates_outage(api, gateway):
    sim = start(api)
    gateway.delivery_down = True
    r = api.get(f"/api/v1/simulations/{sim['id']}")
    assert r.status_code == 200 and r.get_json()["simulation"]["payment_status"] == "unpaid"


def test_event_names_the_launching_admin_and_fictional_attacker(api, gateway):
    from tests.conftest import ADMIN_ID
    sim = start(api)
    event = gateway.events[sim["id"]]
    assert event["launched_by"] == ADMIN_ID
    ind = event["attacker"]
    assert set(ind) == {"alias", "ip", "device", "location"} and ind["alias"].startswith("ATK-")
    assert ind["ip"].rsplit(".", 1)[0] in ("192.0.2", "198.51.100", "203.0.113"), "documentation-range IP only"
    # Stable per simulation, and shown to the admin in the Lab too.
    assert api.get(f"/api/v1/simulations/{sim['id']}").get_json()["simulation"]["attacker_indicators"] == ind
