import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from papay_lab import create_app  # noqa: E402
from papay_lab.config import LabConfig  # noqa: E402

PAIRING_CODE = "TESTPAIR"
BASE = "http://127.0.0.1:5800"
ORIGIN = "http://localhost:5500"


@pytest.fixture
def app(tmp_path):
    return create_app(LabConfig(base_dir=tmp_path, pairing_code=PAIRING_CODE))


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

    def session(self, name="Test run", count=12, seed=42, **extra):
        r = self.post("/api/v1/sessions", {"name": name, "document_count": count, "seed": seed, **extra})
        assert r.status_code == 201, r.get_json()
        return r.get_json()["session"]

    def step(self, sid, step, expect=200):
        r = self.post(f"/api/v1/sessions/{sid}/steps/{step}")
        assert r.status_code == expect, r.get_json()
        return r.get_json()

    def run_until(self, sid, last, backup=True):
        order = ["generate", "access", "discover", "analyze", "impact", "detect", "notify", "recover"]
        for step in order[: order.index(last) + 1]:
            self.step(sid, step)
            if step == "generate" and backup:
                self.step(sid, "backup")


@pytest.fixture
def api(raw):
    r = raw.post(BASE + "/api/v1/pair", json={"code": PAIRING_CODE}, headers={"Origin": ORIGIN})
    assert r.status_code == 200, r.get_json()
    return Api(raw, r.get_json()["token"])


@pytest.fixture
def services(app):
    return app.extensions["lab"]
