import os

import pytest

from papay_lab.sandbox import Sandbox, SandboxError

SID = "a" * 32


@pytest.fixture
def sandbox(tmp_path):
    return Sandbox(tmp_path / "sandbox")


@pytest.mark.parametrize("name", [
    "../escape.csv", "..\\escape.csv", "/etc/passwd", "sub/dir.csv", "evil.exe", "UPPER.csv",
    ".hidden.csv", "x" * 80 + ".csv", "", "file.csv/..", "invoice_0001.csv\x00.txt",
])
def test_rejects_unsafe_filenames(sandbox, name):
    with pytest.raises(SandboxError):
        sandbox.document_path(SID, name)


@pytest.mark.parametrize("sid", ["../x", "a" * 31, "A" * 32, "", "g" * 32])
def test_rejects_bad_session_ids(sandbox, sid):
    with pytest.raises(SandboxError):
        sandbox.documents_dir(sid)


def test_write_read_hash_roundtrip(sandbox):
    digest = sandbox.write_document(SID, "invoice_0001.csv", b"hello")
    assert digest == sandbox.hash_document(SID, "invoice_0001.csv")
    assert sandbox.read_document(SID, "invoice_0001.csv") == b"hello"
    assert sandbox.read_document(SID, "missing_0001.csv") is None


def test_refuses_symlinked_file(sandbox, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("real file outside the sandbox")
    docs = sandbox.documents_dir(SID)
    os.symlink(outside, docs / "invoice_0001.csv")
    with pytest.raises(SandboxError):
        sandbox.write_document(SID, "invoice_0001.csv", b"overwrite")
    assert outside.read_text() == "real file outside the sandbox"


def test_refuses_symlinked_session_directory(sandbox, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    os.symlink(target, sandbox.root / SID)
    with pytest.raises(SandboxError):
        sandbox.write_document(SID, "invoice_0001.csv", b"data")
    assert not any(target.iterdir())


def test_delete_session_only_removes_its_folder(sandbox, tmp_path):
    sandbox.write_document(SID, "invoice_0001.csv", b"x")
    keep = tmp_path / "keep.txt"
    keep.write_text("keep")
    sandbox.delete_session(SID)
    assert not (sandbox.root / SID).exists()
    assert keep.exists()
