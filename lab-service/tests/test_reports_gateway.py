import csv
import hashlib
import hmac
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from papay_lab.config import LabConfig
from papay_lab.papay_gateway import GatewayError, PapayGateway, sign
from tests.conftest import BOB


# ------------------------------------------------------------------ reports
def test_json_and_csv_reports(api):
    sim = api.create(BOB, "ransomware", note="Class exercise, week 3")
    api.move(sim["id"], "running")
    api.move(sim["id"], "detected")
    r = api.get("/api/v1/reports/simulations.json")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    report = json.loads(r.data)
    row = report["simulations"][0]
    assert report["environment"] == "Controlled Simulation"
    assert row["simulation_id"] == sim["id"] and row["target_user_id"] == BOB
    assert row["start_time"] and row["detection_time"] and row["end_time"] is None
    assert row["final_status"] == "detected" and row["event_delivery_status"] == "delivered"
    assert row["payment_status"] == "unpaid"

    r = api.get("/api/v1/reports/simulations.csv")
    rows = list(csv.DictReader(io.StringIO(r.data.decode())))
    assert rows[0]["simulation_id"] == sim["id"]
    assert set(rows[0]) >= {"simulation_id", "target_user_id", "simulation_type", "start_time", "end_time",
                            "detection_time", "final_status", "event_delivery_status"}


def test_csv_formula_injection_neutralised(api, gateway):
    gateway.users[BOB]["email"] = "=cmd|' /C calc'!A0@papay.test"
    api.create(BOB)
    rows = list(csv.DictReader(io.StringIO(api.get("/api/v1/reports/simulations.csv").data.decode())))
    assert rows[0]["target_email"].startswith("'=")


# ------------------------------------------------------------------ gateway client
def test_signature_matches_shared_vector():
    # Same vector as tests/gateway/gateway.test.mjs (JavaScript side).
    assert sign("k" * 32, "1800000000", "0123456789abcdef0123456789abcdef", "{}") == \
        "16f7e7995bd7c93838a7252517d443cf7d76e48d07d66c900913b66dae6e0973"


class _Handler(BaseHTTPRequestHandler):
    secret = "g" * 40
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        ts, nonce, sig = self.headers["X-Lab-Timestamp"], self.headers["X-Lab-Nonce"], self.headers["X-Lab-Signature"]
        expected = hmac.new(self.secret.encode(), f"{ts}.{nonce}.{body}".encode(), hashlib.sha256).hexdigest()
        type(self).seen.append((nonce, json.loads(body)))
        if not hmac.compare_digest(expected, sig):
            return self._send(401, {"error": {"code": "bad_signature"}})
        action = json.loads(body)["action"]
        if action == "verify_admin":
            return self._send(403, {"error": {"code": "not_admin", "message": "Only admins."}})
        return self._send(200, {"data": {"eligible": True, "reason": None, "action": action}})

    def _send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/functions/v1/security-lab-gateway"
    server.shutdown()


def test_client_signs_every_request_with_fresh_nonce(tmp_path, fake_server):
    _Handler.seen = []
    gw = PapayGateway(LabConfig(base_dir=tmp_path, gateway_url=fake_server, gateway_secret="g" * 40))
    assert gw.check_target(BOB, None)["eligible"] is True
    assert gw.list_targets("bob", True, 10, 0)["action"] == "list_targets"
    nonces = [n for n, _ in _Handler.seen]
    assert len(set(nonces)) == 2 and all(len(n) == 32 for n in nonces)
    assert _Handler.seen[0][1] == {"action": "check_target", "params": {"user_id": BOB}}


def test_client_maps_errors(tmp_path, fake_server):
    gw = PapayGateway(LabConfig(base_dir=tmp_path, gateway_url=fake_server, gateway_secret="g" * 40))
    with pytest.raises(GatewayError) as err:
        gw.verify_admin("token-" + "x" * 30)
    assert err.value.status == 403 and err.value.code == "not_admin"
    wrong = PapayGateway(LabConfig(base_dir=tmp_path, gateway_url=fake_server, gateway_secret="w" * 40))
    with pytest.raises(GatewayError) as err:
        wrong.check_target(BOB, None)
    assert err.value.status == 502


def test_client_unreachable(tmp_path):
    gw = PapayGateway(LabConfig(base_dir=tmp_path, gateway_url="http://127.0.0.1:9/fn", gateway_secret="g" * 40,
                                gateway_timeout_seconds=1))
    with pytest.raises(GatewayError) as err:
        gw.check_target(BOB, None)
    assert err.value.code == "gateway_unavailable"
