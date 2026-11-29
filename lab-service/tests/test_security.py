import re
from pathlib import Path

import pytest

from papay_lab import create_app
from papay_lab.config import LabConfig
from tests.conftest import BASE, ORIGIN, USER_TOKEN, Api, sign_in


def test_health_is_public_and_hardened(raw):
    r = raw.get(BASE + "/api/v1/health")
    assert r.status_code == 200
    assert r.get_json()["mode"] == "status-only simulation"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]


def test_foreign_host_and_origin_rejected(raw):
    assert raw.get("http://evil.example:5800/api/v1/health").status_code == 403
    r = raw.get(BASE + "/api/v1/health", headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    # Papay's own origin is no longer allowed: the lab has its own frontend.
    assert raw.get(BASE + "/api/v1/health", headers={"Origin": "http://localhost:5500"}).status_code == 403


def test_cors_only_for_lab_frontend(raw):
    r = raw.get(BASE + "/api/v1/health", headers={"Origin": ORIGIN})
    assert r.headers["Access-Control-Allow-Origin"] == ORIGIN


def test_everything_else_requires_admin_session(raw):
    for path in ("/api/v1/me", "/api/v1/stats", "/api/v1/targets", "/api/v1/simulations", "/api/v1/reports/simulations.csv"):
        r = raw.get(BASE + path, headers={"Origin": ORIGIN})
        assert r.status_code == 401, path
    r = raw.get(BASE + "/api/v1/stats", headers={"Authorization": "Bearer forged-token", "Origin": ORIGIN})
    assert r.status_code == 401


def test_admin_sign_in_issues_session(raw, api):
    me = api.get("/api/v1/me").get_json()["admin"]
    assert me["email"] == "admin@papay.test"


def test_normal_user_cannot_sign_in(raw):
    r = sign_in(raw, USER_TOKEN)
    assert r.status_code == 403
    assert r.get_json()["error"]["code"] == "not_admin"


def test_invalid_papay_session_rejected(raw):
    r = sign_in(raw, "garbage-token-" + "y" * 20)
    assert r.status_code == 401


def test_sign_in_validates_body(raw):
    r = raw.post(BASE + "/api/v1/session", json={"access_token": "short"}, headers={"Origin": ORIGIN})
    assert r.status_code == 400
    r = raw.post(BASE + "/api/v1/session", json={"access_token": "x" * 30, "role": "admin"}, headers={"Origin": ORIGIN})
    assert r.get_json()["error"]["code"] == "unknown_fields"


def test_sign_in_is_rate_limited(raw):
    codes = [sign_in(raw, "garbage-token-" + "y" * 20).status_code for _ in range(12)]
    assert 429 in codes


def test_sign_out_revokes_session(api):
    assert api.delete("/api/v1/session").status_code == 200
    assert api.get("/api/v1/me").status_code == 401


def test_gateway_outage_is_reported(raw, gateway):
    gateway.down = True
    r = sign_in(raw)
    assert r.status_code == 502
    assert r.get_json()["error"]["code"] == "gateway_unavailable"


def test_body_limits_and_json_only(api):
    r = api.client.post(BASE + "/api/v1/simulations", data="x" * 20000, headers={**api.headers, "Content-Type": "application/json"})
    assert r.status_code == 413
    r = api.client.post(BASE + "/api/v1/simulations", data="a=b", headers={**api.headers, "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415


def test_config_refuses_non_loopback_and_weak_gateway(tmp_path):
    with pytest.raises(ValueError):
        LabConfig(base_dir=tmp_path, host="0.0.0.0").validate(require_gateway=False)
    with pytest.raises(ValueError):
        LabConfig(base_dir=tmp_path, allowed_origins=("http://evil.example",)).validate(require_gateway=False)
    with pytest.raises(ValueError):
        LabConfig(base_dir=tmp_path, gateway_url="http://papay.example/fn", gateway_secret="s" * 40).validate()
    with pytest.raises(ValueError):
        LabConfig(base_dir=tmp_path, gateway_url="https://x.supabase.co/functions/v1/security-lab-gateway", gateway_secret="short").validate()
    LabConfig(base_dir=tmp_path, gateway_url="https://x.supabase.co/functions/v1/security-lab-gateway", gateway_secret="s" * 40).validate()
    LabConfig(base_dir=tmp_path, gateway_url="http://127.0.0.1:54321/functions/v1/security-lab-gateway", gateway_secret="s" * 40).validate()


def test_create_app_without_gateway_requires_config(tmp_path):
    with pytest.raises(ValueError):
        create_app(LabConfig(base_dir=tmp_path))


def test_static_guard_no_destructive_or_unexpected_capabilities():
    """The service may not touch files outside its database, spawn processes,
    use cryptography to encrypt data, or hold Supabase credentials. Network
    access is allowed in exactly one module: the signed gateway client."""
    root = Path(__file__).resolve().parent.parent / "papay_lab"
    files = {p.name: p.read_text(encoding="utf-8") for p in root.rglob("*.py")}
    for name, source in files.items():
        imports = "\n".join(l.strip() for l in source.splitlines() if l.strip().startswith(("import ", "from ")))
        for module in ("requests", "http.client", "socket", "subprocess", "ctypes", "multiprocessing", "shutil",
                       "Crypto", "cryptography", "nacl", "smtplib", "ftplib", "glob"):
            assert not re.search(rf"^(import|from)\s+{re.escape(module)}\b", imports, re.M), (name, module)
        if name != "papay_gateway.py":
            # urllib.parse (pure URL parsing) is fine; urllib.request/error do network I/O.
            assert not re.search(r"^(import|from)\s+urllib(\.(request|error|response))?(\s|$)", imports, re.M), (name, "urllib")
        for token in ("create_client", "SUPABASE_", "service_role", "sb_secret_", "os.system", "os.remove", "os.unlink",
                      "os.rename", "rmtree", ".unlink(", "Fernet", "AES.new", "write_bytes", "write_text"):
            assert token not in source, (name, token)
        # No direct file access at all (sqlite3.connect is the only storage path).
        assert not re.search(r"(?<![\w.])open\(|os\.open\(|Path\([^)]*\)\.open\(", source), (name, "open(")
