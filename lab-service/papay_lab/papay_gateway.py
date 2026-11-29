"""Client for Papay's `security-lab-gateway` Edge Function.

This is the ONLY module in the lab service allowed to make network calls,
and it talks to exactly one configured URL. Every request is signed:

    X-Lab-Timestamp: unix seconds
    X-Lab-Nonce:     32 random hex chars (single use)
    X-Lab-Signature: hex HMAC-SHA256(secret, f"{timestamp}.{nonce}.{body}")

The lab never holds Supabase credentials; the shared secret only lets it ask
the gateway the questions defined in gateway.js.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request
from typing import Any, Protocol

from .config import LabConfig, gateway_url_ok
from .errors import LabError


def sign(secret: str, timestamp: str, nonce: str, body: str) -> str:
    return hmac.new(secret.encode(), f"{timestamp}.{nonce}.{body}".encode(), hashlib.sha256).hexdigest()


class Gateway(Protocol):
    def verify_admin(self, access_token: str) -> dict: ...
    def list_targets(self, search: str | None, eligible_only: bool, limit: int, offset: int) -> dict: ...
    def check_target(self, user_id: str, admin_id: str | None) -> dict: ...
    def deliver_event(self, event: dict) -> dict: ...
    def update_event_status(self, incident_id: str, user_id: str, status: str) -> dict: ...
    def get_event_status(self, incident_ids: list[str]) -> list[dict]: ...


class GatewayError(LabError):
    pass


class PapayGateway:
    def __init__(self, config: LabConfig):
        if not gateway_url_ok(config.gateway_url):
            raise ValueError("Invalid gateway URL.")
        self.url = config.gateway_url
        self.secret = config.gateway_secret
        self.timeout = config.gateway_timeout_seconds

    def _call(self, action: str, params: dict[str, Any]) -> Any:
        body = json.dumps({"action": action, "params": params}, separators=(",", ":"))
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        req = urllib.request.Request(
            self.url,
            data=body.encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Lab-Timestamp": ts,
                "X-Lab-Nonce": nonce,
                "X-Lab-Signature": sign(self.secret, ts, nonce, body),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:  # noqa: S310 - URL validated in __init__
                payload = json.loads(res.read(256 * 1024) or b"{}")
                return payload.get("data")
        except urllib.error.HTTPError as err:
            try:
                info = json.loads(err.read(16 * 1024) or b"{}").get("error", {})
            except ValueError:
                info = {}
            code = info.get("code", "gateway_error")
            if code in ("invalid_session", "not_admin"):
                raise GatewayError(401 if code == "invalid_session" else 403, code, info.get("message", "Not allowed.")) from None
            raise GatewayError(502, "gateway_error", f"Papay gateway refused the request ({code}).") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise GatewayError(502, "gateway_unavailable", "Papay gateway is unreachable. Check LAB_GATEWAY_URL.") from None

    def verify_admin(self, access_token: str) -> dict:
        return self._call("verify_admin", {"access_token": access_token})

    def list_targets(self, search: str | None, eligible_only: bool, limit: int, offset: int) -> dict:
        return self._call("list_targets", {"search": search, "eligible_only": eligible_only, "limit": limit, "offset": offset})

    def check_target(self, user_id: str, admin_id: str | None) -> dict:
        params = {"user_id": user_id}
        if admin_id:
            params["admin_id"] = admin_id
        return self._call("check_target", params)

    def deliver_event(self, event: dict) -> dict:
        return self._call("deliver_event", event)

    def update_event_status(self, incident_id: str, user_id: str, status: str) -> dict:
        return self._call("update_event_status", {"incident_id": incident_id, "user_id": user_id, "status": status})

    def get_event_status(self, incident_ids: list[str]) -> list[dict]:
        return self._call("get_event_status", {"incident_ids": incident_ids}) or []
