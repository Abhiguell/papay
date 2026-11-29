"""Configuration for the Papay Security Lab service.

The service is a local, educational tool. Every default here keeps it on the
loopback interface and restricts it to the Papay frontend's local origins.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
DEFAULT_ORIGINS = ("http://localhost:5500", "http://127.0.0.1:5500")
PAIRING_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L


def _local_origin(origin: str) -> bool:
    """Only http(s) origins on a loopback host are acceptable."""
    for scheme in ("http://", "https://"):
        if origin.startswith(scheme):
            host = origin[len(scheme):].split(":")[0].strip("[]")
            return host in LOOPBACK_HOSTS
    return False


def new_pairing_code() -> str:
    return "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))


@dataclass(frozen=True)
class LabConfig:
    base_dir: Path
    host: str = "127.0.0.1"
    port: int = 5800
    allowed_origins: tuple[str, ...] = DEFAULT_ORIGINS
    pairing_code: str = field(default_factory=new_pairing_code)
    token_ttl_seconds: int = 8 * 60 * 60
    rate_limit_per_minute: int = 300
    max_body_bytes: int = 16 * 1024
    min_documents: int = 5
    max_documents: int = 200
    max_sessions: int = 100
    max_document_bytes: int = 64 * 1024

    @property
    def data_dir(self) -> Path:
        return self.base_dir / "data"

    @property
    def sandbox_dir(self) -> Path:
        return self.base_dir / "sandbox"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "lab.sqlite3"

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}")

    def validate(self) -> "LabConfig":
        if self.host not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing to bind to {self.host!r}. The Security Lab only listens on loopback "
                f"({', '.join(LOOPBACK_HOSTS)})."
            )
        if not 1024 <= self.port <= 65535:
            raise ValueError("LAB_PORT must be between 1024 and 65535.")
        bad = [o for o in self.allowed_origins if not _local_origin(o)]
        if bad:
            raise ValueError(f"LAB_ALLOWED_ORIGINS may only contain loopback origins, got {bad}.")
        if len(self.pairing_code) < 8:
            raise ValueError("Pairing code must be at least 8 characters.")
        return self

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "LabConfig":
        base = base_dir or Path(os.environ.get("LAB_BASE_DIR", Path(__file__).resolve().parent.parent))
        origins = tuple(
            o.strip().rstrip("/")
            for o in os.environ.get("LAB_ALLOWED_ORIGINS", ",".join(DEFAULT_ORIGINS)).split(",")
            if o.strip()
        )
        kwargs: dict = {
            "base_dir": Path(base),
            "host": os.environ.get("LAB_HOST", "127.0.0.1"),
            "port": int(os.environ.get("LAB_PORT", "5800")),
            "allowed_origins": origins,
        }
        if os.environ.get("LAB_PAIRING_CODE"):
            kwargs["pairing_code"] = os.environ["LAB_PAIRING_CODE"].strip().upper()
        return cls(**kwargs).validate()
