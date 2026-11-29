import re
from pathlib import Path

import pytest

from papay_lab.config import LabConfig
from tests.conftest import BASE, ORIGIN, PAIRING_CODE


def test_health_is_public_and_hardened(raw):
    r = raw.get(BASE + "/api/v1/health")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("host", ["evil.example", "192.168.1.10:5800", "127.0.0.1:9999", "attacker.test:5800"])
def test_foreign_host_header_is_rejected(raw, host):
    r = raw.get("/api/v1/health", headers={"Host": host})
    assert r.status_code == 403
    assert r.get_json()["error"]["code"] == "host_not_allowed"


def test_foreign_origin_is_rejected_and_gets_no_cors(raw):
    r = raw.get(BASE + "/api/v1/health", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert "Access-Control-Allow-Origin" not in r.headers


def test_allowed_origin_gets_cors_and_preflight(raw):
    r = raw.options(BASE + "/api/v1/sessions", headers={
        "Origin": ORIGIN, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"})
    assert r.status_code == 200
    assert r.headers["Access-Control-Allow-Origin"] == ORIGIN
    assert "Authorization" in r.headers["Access-Control-Allow-Headers"]


def test_protected_endpoints_require_token(raw):
    for path in ("/api/v1/stats", "/api/v1/sessions", "/api/v1/payments", "/api/v1/reports/summary.csv"):
        r = raw.get(BASE + path)
        assert r.status_code == 401, path
    r = raw.get(BASE + "/api/v1/stats", headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401


def test_wrong_pairing_code_then_lockout(raw):
    for _ in range(5):
        r = raw.post(BASE + "/api/v1/pair", json={"code": "WRONGCODE"})
        assert r.status_code == 401
    r = raw.post(BASE + "/api/v1/pair", json={"code": PAIRING_CODE})
    assert r.status_code == 429, "locked out even with the right code"


def test_pairing_is_case_insensitive_and_unpair_revokes(api, raw):
    assert api.get("/api/v1/stats").status_code == 200
    assert api.post("/api/v1/unpair").status_code == 200
    assert api.get("/api/v1/stats").status_code == 401
    r = raw.post(BASE + "/api/v1/pair", json={"code": PAIRING_CODE.lower()})
    assert r.status_code == 200


def test_non_json_body_and_oversized_body(api):
    r = api.client.post(BASE + "/api/v1/sessions", data="name=x", headers={**api.headers, "Content-Type": "text/plain"})
    assert r.status_code == 415
    r = api.post("/api/v1/sessions", {"name": "x" * 40_000, "document_count": 10})
    assert r.status_code == 413


def test_config_refuses_public_bind_and_foreign_origins(tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        LabConfig(base_dir=tmp_path, host="0.0.0.0").validate()
    with pytest.raises(ValueError, match="loopback origins"):
        LabConfig(base_dir=tmp_path, allowed_origins=("https://papay.example.com",)).validate()
    with pytest.raises(ValueError):
        LabConfig(base_dir=tmp_path, pairing_code="short").validate()
    LabConfig(base_dir=tmp_path, host="127.0.0.1").validate()


def test_config_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LAB_HOST", "0.0.0.0")
    with pytest.raises(ValueError):
        LabConfig.from_env(tmp_path)
    monkeypatch.setenv("LAB_HOST", "127.0.0.1")
    monkeypatch.setenv("LAB_PAIRING_CODE", "abcdefgh")
    cfg = LabConfig.from_env(tmp_path)
    assert cfg.pairing_code == "ABCDEFGH"


def test_errors_are_json(api):
    r = api.get("/api/v1/does-not-exist")
    assert r.status_code == 404 and r.get_json()["error"]["code"] == "not_found"
    r = api.delete("/api/v1/stats")
    assert r.status_code == 405


def test_lab_service_has_no_supabase_network_or_crypto_code():
    """Static guard: the engine imports nothing that could reach the network,
    spawn processes or encrypt data, and holds no Supabase credentials."""
    root = Path(__file__).resolve().parent.parent / "papay_lab"
    source = "\n".join(p.read_text() for p in root.rglob("*.py"))
    imports = "\n".join(l.strip() for l in source.splitlines() if l.strip().startswith(("import ", "from ")))
    for module in ("requests", "urllib", "http.client", "socket", "subprocess", "ctypes", "multiprocessing",
                   "Crypto", "cryptography", "nacl", "ssl", "smtplib", "ftplib"):
        assert not re.search(rf"^(import|from)\s+{re.escape(module)}\b", imports, re.M), module
    for token in ("create_client", "SUPABASE_", "service_role", "sb_secret_", "os.system", "Fernet", "AES.new"):
        assert token not in source, token
