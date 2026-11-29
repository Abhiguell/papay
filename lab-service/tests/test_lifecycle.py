import hashlib

from papay_lab.file_monitor import LOCK_MARKER
from papay_lab.synthetic_data import NOTICE, generate_documents


def _docs(api, sid):
    return api.get(f"/api/v1/sessions/{sid}/documents").get_json()["documents"]


def test_generation_is_deterministic_and_labelled():
    a = generate_documents(20, 7)
    b = generate_documents(20, 7)
    assert [d.content for d in a] == [d.content for d in b]
    assert len({d.filename for d in a}) == 20
    assert {d.doc_type for d in a} >= {"invoice", "payroll", "bank_statement", "tax_report", "expense_claim", "vendor_contract"}
    assert all(NOTICE.encode() in d.content for d in a)


def test_full_lifecycle_with_backup(api, services):
    s = api.session(count=12)
    sid = s["id"]
    assert s["state"] == "created" and s["next_step"] == "generate"

    api.step(sid, "generate")
    docs = _docs(api, sid)
    assert len(docs) == 12 and all(d["status"] == "clean" for d in docs)
    originals = {}
    for d in docs:
        data = services.sandbox.read_document(sid, d["filename"])
        assert hashlib.sha256(data).hexdigest() == d["original_sha256"]
        originals[d["filename"]] = data

    backup = api.step(sid, "backup")["result"]
    assert backup["file_count"] == 12

    access = api.step(sid, "access")["result"]
    assert access["id"] == "phishing_attachment" and access["red_flags"]
    api.step(sid, "discover")
    api.step(sid, "analyze")
    assert all(d["sensitivity"] in ("low", "medium", "high") for d in _docs(api, sid))

    api.step(sid, "impact")
    for d in _docs(api, sid):
        assert d["status"] == "locked"
        data = services.sandbox.read_document(sid, d["filename"])
        assert data.startswith(LOCK_MARKER), "impact writes a plain-text marker, not ciphertext"
        assert b"No encryption was performed" in data

    detect = api.step(sid, "detect")["result"]
    assert detect["mismatched"] == 12 and detect["lock_markers"] == 12 and detect["mass_modification"] is True

    notify = api.step(sid, "notify")["result"]
    assert notify["incident"]["status"] == "open" and notify["incident"]["severity"] == "critical"
    notice = notify["ransom_notice"]
    assert notice["kind"] == "ransom_notice"
    assert notice["body"].startswith("SIMULATION ONLY")
    assert notice["details"]["fictional"] is True and notice["details"]["demand_amount"] == 12 * 25_000
    assert notify["demand"]["status"] == "open" and notify["demand"]["round"] == 1

    rec = api.step(sid, "recover")
    assert rec["session"]["state"] == "recovered" and rec["session"]["completed_at"]
    result = rec["result"]
    assert result["restored"] == 12 and result["success_rate"] == 1.0
    for f in result["files"]:
        assert f["original_sha256"] == f["restored_sha256"]
    for d in _docs(api, sid):
        assert d["status"] == "restored"
        assert services.sandbox.read_document(sid, d["filename"]) == originals[d["filename"]]

    incidents = api.get(f"/api/v1/sessions/{sid}/incidents").get_json()["incidents"]
    assert incidents[0]["status"] == "resolved" and incidents[0]["resolved_at"]

    scan = api.post(f"/api/v1/sessions/{sid}/scan").get_json()
    assert scan["matched"] == 12 and scan["mismatched"] == 0


def test_recovery_without_backup_fails_safely(api):
    sid = api.session(count=6)["id"]
    api.run_until(sid, "recover", backup=False)
    s = api.get(f"/api/v1/sessions/{sid}").get_json()["session"]
    assert s["stats"]["unrecoverable"] == 6 and s["stats"]["restored"] == 0
    incident = api.get(f"/api/v1/sessions/{sid}/incidents").get_json()["incidents"][0]
    assert incident["status"] == "contained"
    stats = api.get("/api/v1/stats").get_json()
    assert stats["recovery"]["success_rate"] == 0.0


def test_steps_must_run_in_order(api):
    sid = api.session()["id"]
    r = api.post(f"/api/v1/sessions/{sid}/steps/impact")
    assert r.status_code == 409 and "Next step is 'generate'" in r.get_json()["error"]["message"]
    api.step(sid, "generate")
    api.step(sid, "generate", expect=409)
    api.step(sid, "discover", expect=409)  # initial access must come first
    api.step(sid, "backup")
    api.step(sid, "backup", expect=409)
    for st in ("access", "discover", "analyze", "impact"):
        api.step(sid, st)
    r = api.post(f"/api/v1/sessions/{sid}/steps/backup")
    assert r.status_code == 409 and r.get_json()["error"]["code"] in ("backup_exists", "backup_not_allowed")
    assert api.post(f"/api/v1/sessions/{sid}/steps/explode").status_code == 400


def test_backup_after_attack_is_refused(api):
    sid = api.session()["id"]
    api.run_until(sid, "impact", backup=False)
    r = api.post(f"/api/v1/sessions/{sid}/steps/backup")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "backup_not_allowed"


def test_impact_only_touches_manifest_files(api, services):
    sid = api.session(count=5)["id"]
    api.step(sid, "generate")
    stray = services.sandbox.documents_dir(sid) / "notes_0001.txt"
    stray.write_bytes(b"not in the manifest")
    for st in ("access", "discover", "analyze", "impact"):
        api.step(sid, st)
    assert stray.read_bytes() == b"not in the manifest"


def test_backup_verification_detects_tampering(api, services):
    sid = api.session(count=5)["id"]
    api.step(sid, "generate")
    backup = api.step(sid, "backup")["result"]
    ok = api.post(f"/api/v1/backups/{backup['id']}/verify").get_json()
    assert ok["verified"] is True
    path = services.sandbox.backup_path(sid, backup["id"], ok["files"][0]["filename"])
    path.write_bytes(b"tampered")
    bad = api.post(f"/api/v1/backups/{backup['id']}/verify").get_json()
    assert bad["verified"] is False and bad["backup"]["verification_status"] == "corrupted"


def test_corrupted_backup_gives_partial_recovery(api, services):
    sid = api.session(count=5)["id"]
    api.step(sid, "generate")
    backup = api.step(sid, "backup")["result"]
    first = _docs(api, sid)[0]["filename"]
    services.sandbox.backup_path(sid, backup["id"], first).write_bytes(b"tampered")
    for step in ("access", "discover", "analyze", "impact", "detect", "notify"):
        api.step(sid, step)
    result = api.step(sid, "recover")["result"]
    assert result["restored"] == 4 and result["failed"] == 1
    assert api.get(f"/api/v1/sessions/{sid}/incidents").get_json()["incidents"][0]["status"] == "contained"


def test_document_preview_and_delete(api, services):
    sid = api.session(count=5)["id"]
    api.step(sid, "generate")
    doc = _docs(api, sid)[0]
    p = api.get(f"/api/v1/sessions/{sid}/documents/{doc['id']}").get_json()
    assert NOTICE in p["preview"] and p["sha256"] == doc["original_sha256"]
    assert api.get(f"/api/v1/sessions/{sid}/documents/{'b' * 32}").status_code == 404
    assert api.delete(f"/api/v1/sessions/{sid}").status_code == 200
    assert api.get(f"/api/v1/sessions/{sid}").status_code == 404
    assert not (services.sandbox.root / sid).exists()


def test_session_validation(api):
    bad = [
        {"name": "ok name", "document_count": 1},
        {"name": "ok name", "document_count": 500},
        {"name": "ok name", "document_count": "10"},
        {"name": "ok name", "document_count": True},
        {"name": "<script>", "document_count": 10},
        {"name": "x", "document_count": 10},
        {"name": "ok name", "document_count": 10, "seed": -1},
        {"name": "ok name", "document_count": 10, "path": "/etc"},
        {"document_count": 10},
    ]
    for body in bad:
        r = api.post("/api/v1/sessions", body)
        assert r.status_code == 400, body
    assert api.get("/api/v1/sessions/not-a-hex-id").status_code == 400
    assert api.get("/api/v1/sessions/" + "c" * 32).status_code == 404


def test_session_limit(api, services):
    object.__setattr__(services.config, "max_sessions", 2)
    api.session(name="one"); api.session(name="two")
    r = api.post("/api/v1/sessions", {"name": "three", "document_count": 5})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "session_limit"
