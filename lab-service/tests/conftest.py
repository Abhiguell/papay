import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from papay_lab import create_app  # noqa: E402
from papay_lab.config import LabConfig  # noqa: E402
from papay_lab.papay_gateway import GatewayError  # noqa: E402

BASE = "http://127.0.0.1:5800"
ORIGIN = "http://localhost:5600"

ADMIN_ID = "11111111-1111-1111-1111-111111111111"
BOB = "22222222-2222-2222-2222-222222222222"     # eligible user
CAROL = "33333333-3333-3333-3333-333333333333"   # user without consent
DAVE = "44444444-4444-4444-4444-444444444444"    # suspended user
ADMIN_TOKEN = "admin-access-token-" + "x" * 20
USER_TOKEN = "user-access-token-" + "x" * 20


class FakeGateway:
    """Stands in for Papay's signed gateway. Mutable, so tests can revoke consent."""

    def __init__(self):
        self.users = {
            ADMIN_ID: {"id": ADMIN_ID, "full_name": "Ana Admin", "email": "admin@papay.test", "role": "admin",
                       "account_status": "active", "simulation_consent": False},
            BOB: {"id": BOB, "full_name": "Bob Santoso", "email": "bob@papay.test", "role": "user",
                  "account_status": "active", "simulation_consent": True},
            CAROL: {"id": CAROL, "full_name": "Carol", "email": "carol@papay.test", "role": "user",
                    "account_status": "active", "simulation_consent": False},
            DAVE: {"id": DAVE, "full_name": "Dave", "email": "dave@papay.test", "role": "user",
                   "account_status": "suspended", "simulation_consent": True},
        }
        self.checks: list[tuple[str, str | None]] = []
        self.down = False
        # Event side of Papay, with the same idempotency rules as the database.
        self.events: dict[str, dict] = {}
        self.deliveries: list[dict] = []
        self.delivery_down = False

    def _reason(self, u):
        if u is None:
            return "not_found"
        if u["role"] != "user":
            return "admin_account"
        if u["account_status"] != "active":
            return "account_inactive"
        if not u["simulation_consent"]:
            return "no_consent"
        return None

    def _guard(self):
        if self.down:
            raise GatewayError(502, "gateway_unavailable", "Papay gateway is unreachable.")

    def verify_admin(self, access_token):
        self._guard()
        if access_token == ADMIN_TOKEN:
            u = self.users[ADMIN_ID]
            return {"is_admin": True, "id": u["id"], "email": u["email"], "full_name": u["full_name"]}
        if access_token == USER_TOKEN:
            raise GatewayError(403, "not_admin", "Only active Papay admins can use the Security Lab.")
        raise GatewayError(401, "invalid_session", "Papay session is not valid.")

    def list_targets(self, search, eligible_only, limit, offset):
        self._guard()
        rows = [dict(u, ineligible_reason=self._reason(u), eligible=self._reason(u) is None) for u in self.users.values()]
        if search:
            rows = [r for r in rows if search.lower() in (r["full_name"] + r["email"]).lower()]
        if eligible_only:
            rows = [r for r in rows if r["eligible"]]
        return {"total": len(rows), "users": rows[offset:offset + limit]}

    def check_target(self, user_id, admin_id):
        self._guard()
        self.checks.append((user_id, admin_id))
        u = self.users.get(user_id)
        reason = self._reason(u)
        out = {"eligible": reason is None, "reason": reason}
        if u:
            out["user"] = u
        return out

    def _delivery_guard(self):
        self._guard()
        if self.delivery_down:
            raise GatewayError(502, "gateway_unavailable", "Papay gateway is unreachable.")

    def deliver_event(self, event):
        self._delivery_guard()
        self.deliveries.append(event)
        existing = self.events.get(event["incident_id"])
        if existing:
            if existing["user_id"] != event["user_id"]:
                return {"accepted": False, "reason": "incident_conflict"}
            return {"accepted": True, "duplicate": True}
        if self._reason(self.users.get(event["user_id"])):
            return {"accepted": False, "reason": "target_ineligible"}
        self.events[event["incident_id"]] = {**event, "payment_status": "unpaid" if event.get("ransom_amount") else None}
        return {"accepted": True, "duplicate": False}

    def update_event_status(self, incident_id, user_id, status):
        self._delivery_guard()
        e = self.events.get(incident_id)
        if not e:
            return {"updated": False, "reason": "not_found"}
        if e["user_id"] != user_id:
            return {"updated": False, "reason": "incident_conflict"}
        e["status"] = status
        return {"updated": True}

    def get_event_status(self, incident_ids):
        self._delivery_guard()
        return [{"incident_id": i, "status": self.events[i].get("status"), "payment_status": self.events[i].get("payment_status"),
                 "paid_at": self.events[i].get("paid_at")} for i in incident_ids if i in self.events]

    def user_pays(self, incident_id):
        """What pay_simulation_ransom() does on Papay's side."""
        self.events[incident_id].update(payment_status="paid", paid_at="2026-11-30T10:00:00.000Z")


@pytest.fixture
def gateway():
    return FakeGateway()


@pytest.fixture
def app(tmp_path, gateway):
    return create_app(LabConfig(base_dir=tmp_path), gateway=gateway)


@pytest.fixture
def raw(app):
    """Unauthenticated client that targets the loopback host."""
    return app.test_client()


class Api:
    def __init__(self, client, token):
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}", "Origin": ORIGIN}

    def get(self, path, **kw):
        return self.client.get(BASE + path, headers=self.headers, **kw)

    def post(self, path, json=None, **kw):
        return self.client.post(BASE + path, headers=self.headers, json=json if json is not None else {}, **kw)

    def delete(self, path, **kw):
        return self.client.delete(BASE + path, headers=self.headers, **kw)

    def create(self, target=BOB, sim_type="suspicious_login", expect=201, **extra):
        r = self.post("/api/v1/simulations", {"simulation_type": sim_type, "target_user_id": target, **extra})
        assert r.status_code == expect, r.get_json()
        return r.get_json().get("simulation") or r.get_json()

    def move(self, sim_id, to, expect=200):
        r = self.post(f"/api/v1/simulations/{sim_id}/transition", {"to": to})
        assert r.status_code == expect, r.get_json()
        return r.get_json().get("simulation") or r.get_json()


def sign_in(raw, token=ADMIN_TOKEN):
    return raw.post(BASE + "/api/v1/session", json={"access_token": token}, headers={"Origin": ORIGIN})


@pytest.fixture
def api(raw):
    r = sign_in(raw)
    assert r.status_code == 200, r.get_json()
    return Api(raw, r.get_json()["token"])


@pytest.fixture
def services(app):
    return app.extensions["lab"]
