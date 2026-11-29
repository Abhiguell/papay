"""Path-jailed file access for synthetic lab documents.

Every file the lab touches lives under ``sandbox/<session_id>/``. This module
is the only place that opens files, and it refuses anything that:

* is not a plain generated filename (no separators, no dot-dot, fixed extensions);
* resolves outside the session's sandbox directory;
* is a symlink, or sits under a symlinked directory.

The simulation engine additionally checks every file against the session's
manifest in the database, so even files dropped into the sandbox by hand are
never touched.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
from pathlib import Path

SESSION_ID_RE = re.compile(r"^[a-f0-9]{32}$")
BACKUP_ID_RE = re.compile(r"^[a-f0-9]{32}$")
FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\.(csv|json|txt)$")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class SandboxError(Exception):
    """Raised when a path would escape the lab sandbox."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Sandbox:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.root = self.root.resolve(strict=True)

    # -- path helpers ----------------------------------------------------------
    def _session_dir(self, session_id: str) -> Path:
        if not SESSION_ID_RE.match(session_id or ""):
            raise SandboxError("Invalid session id.")
        return self.root / session_id

    def _check(self, path: Path, base: Path) -> Path:
        # Refuse symlinks anywhere between the sandbox root and the target.
        probe = path
        while True:
            if probe.is_symlink():
                raise SandboxError("Symlinks are not allowed in the lab sandbox.")
            if probe == self.root or probe.parent == probe:
                break
            probe = probe.parent
        resolved = path.resolve(strict=False)
        if not resolved.is_relative_to(base.resolve(strict=False)) or not resolved.is_relative_to(self.root):
            raise SandboxError("Path escapes the lab sandbox.")
        return resolved

    def documents_dir(self, session_id: str) -> Path:
        d = self._session_dir(session_id) / "documents"
        self._check(d, self.root)  # refuse symlinks before creating anything
        d.mkdir(parents=True, exist_ok=True)
        return self._check(d, self.root)

    def backup_dir(self, session_id: str, backup_id: str) -> Path:
        if not BACKUP_ID_RE.match(backup_id or ""):
            raise SandboxError("Invalid backup id.")
        d = self._session_dir(session_id) / "backups" / backup_id
        self._check(d, self.root)  # refuse symlinks before creating anything
        d.mkdir(parents=True, exist_ok=True)
        return self._check(d, self.root)

    def document_path(self, session_id: str, filename: str) -> Path:
        if not FILENAME_RE.match(filename or ""):
            raise SandboxError("Invalid synthetic filename.")
        base = self.documents_dir(session_id)
        return self._check(base / filename, base)

    def backup_path(self, session_id: str, backup_id: str, filename: str) -> Path:
        if not FILENAME_RE.match(filename or ""):
            raise SandboxError("Invalid synthetic filename.")
        base = self.backup_dir(session_id, backup_id)
        return self._check(base / filename, base)

    # -- file operations -----------------------------------------------------
    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)

    @staticmethod
    def _read(path: Path) -> bytes:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def write_document(self, session_id: str, filename: str, data: bytes) -> str:
        self._write(self.document_path(session_id, filename), data)
        return sha256_bytes(data)

    def read_document(self, session_id: str, filename: str) -> bytes | None:
        path = self.document_path(session_id, filename)
        if not path.exists():
            return None
        return self._read(path)

    def hash_document(self, session_id: str, filename: str) -> str | None:
        data = self.read_document(session_id, filename)
        return None if data is None else sha256_bytes(data)

    def write_backup(self, session_id: str, backup_id: str, filename: str, data: bytes) -> str:
        self._write(self.backup_path(session_id, backup_id, filename), data)
        return sha256_bytes(data)

    def read_backup(self, session_id: str, backup_id: str, filename: str) -> bytes | None:
        path = self.backup_path(session_id, backup_id, filename)
        if not path.exists():
            return None
        return self._read(path)

    def delete_session(self, session_id: str) -> None:
        d = self._session_dir(session_id)
        if d.exists():
            self._check(d, self.root)
            shutil.rmtree(d)
