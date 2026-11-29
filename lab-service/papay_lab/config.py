"""Configuration for the Papay Security Lab service.

The API listens on loopback only and accepts browser requests only from the
Security Lab frontend's origins. It reaches Papay exclusively through the
signed `security-lab-gateway` Edge Function; it never holds Supabase keys.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
DEFAULT_ORIGINS = ("http://localhost:5600", "http://127.0.0.1:5600")


def _is_loopback(host: str | None) -> bool:
    return (host or "").strip("[]") in LOOPBACK_HOSTS


def _local_origin(origin: str) -> bool:
    parts = urlsplit(origin)
    return parts.scheme in ("http", "https") and _is_loopback(parts.hostname) and not parts.path.strip("/")


def gateway_url_ok(url: str) -> bool:
    """HTTPS anywhere, or plain HTTP only to a loopback host (local Supabase / tests)."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return True
    return parts.scheme == "http" and _is_loopback(parts.hostname)


@dataclass(frozen=True)
class LabConfig:
    base_dir: Path
    gateway_url: str = ""
    gateway_secret: str = ""
    host: str = "127.0.0.1"
    port: int = 5800
    allowed_origins: tuple[str, ...] = DEFAULT_ORIGINS
    session_ttl_seconds: int = 8 * 60 * 60
    rate_limit_per_minute: int = 300
    sign_in_attempts_per_minute: int = 10
    max_body_bytes: int = 16 * 1024
    gateway_timeout_seconds: float = 8.0

    @property
    def data_dir(self) -> Path:
        return self.base_dir / "data"

    @property
    def db_path(self) -> Path:
        # New file name: the old ransomware-lab database (lab.sqlite3) is left untouched.
        return self.data_dir / "simulations.sqlite3"

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}")

    def validate(self, require_gateway: bool = True) -> "LabConfig":
        if self.host not in LOOPBACK_HOSTS:
            raise ValueError(f"Refusing to bind to {self.host!r}. The Security Lab only listens on loopback.")
        if not 1024 <= self.port <= 65535:
            raise ValueError("LAB_PORT must be between 1024 and 65535.")
        bad = [o for o in self.allowed_origins if not _local_origin(o)]
        if bad:
            raise ValueError(f"LAB_ALLOWED_ORIGINS may only contain loopback origins, got {bad}.")
        if require_gateway:
            if not gateway_url_ok(self.gateway_url):
                raise ValueError("LAB_GATEWAY_URL must be https://... (or http://localhost for local Supabase).")
            if len(self.gateway_secret) < 32:
                raise ValueError("LAB_GATEWAY_SECRET must be at least 32 characters (same value as the Edge Function secret).")
        return self

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "LabConfig":
        base = base_dir or Path(os.environ.get("LAB_BASE_DIR", Path(__file__).resolve().parent.parent))
        origins = tuple(
            o.strip().rstrip("/")
            for o in os.environ.get("LAB_ALLOWED_ORIGINS", ",".join(DEFAULT_ORIGINS)).split(",")
            if o.strip()
        )
        return cls(
            base_dir=Path(base),
            gateway_url=os.environ.get("LAB_GATEWAY_URL", "").strip(),
            gateway_secret=os.environ.get("LAB_GATEWAY_SECRET", "").strip(),
            host=os.environ.get("LAB_HOST", "127.0.0.1"),
            port=int(os.environ.get("LAB_PORT", "5800")),
            allowed_origins=origins,
        ).validate()
