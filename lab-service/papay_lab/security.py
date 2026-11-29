"""Request security for the lab API.

Layers, applied to every request:

1. Host header allow-list (defeats DNS rebinding).
2. Origin allow-list (CORS only for the Security Lab frontend's local origins).
3. Admin session: a random bearer token issued only after Papay confirmed,
   through the signed gateway, that the signed-in user is an active admin.
4. Per-client rate limiting (stricter for sign-in) and a maximum body size.
"""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from .config import LabConfig
from .engine import Admin
from .errors import LabError

PUBLIC_ENDPOINTS = {"api.health", "api.sign_in"}


class ApiError(LabError):
    """Error raised by the HTTP layer."""


class SessionStore:
    """In-memory admin sessions. They vanish when the service stops."""

    def __init__(self, ttl_seconds: int):
        self.ttl = ttl_seconds
        self._sessions: dict[str, tuple[float, Admin]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def issue(self, admin: Admin) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[self._digest(token)] = (time.time() + self.ttl, admin)
        return token, self.ttl

    def get(self, token: str) -> Admin | None:
        if not token or len(token) > 200:
            return None
        key = self._digest(token)
        with self._lock:
            entry = self._sessions.get(key)
            if entry is None:
                return None
            if entry[0] < time.time():
                del self._sessions[key]
                return None
            return entry[1]

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(self._digest(token), None)


class RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] < now - 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


def install_security(app: Flask, config: LabConfig) -> None:
    sessions = SessionStore(config.session_ttl_seconds)
    limiter = RateLimiter(config.rate_limit_per_minute)
    sign_in_limiter = RateLimiter(config.sign_in_attempts_per_minute)
    app.extensions["lab_sessions"] = sessions
    app.config["MAX_CONTENT_LENGTH"] = config.max_body_bytes

    def cors_headers(response):
        origin = request.headers.get("Origin")
        if origin and origin in config.allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
            response.headers["Access-Control-Expose-Headers"] = "Content-Disposition"
            response.headers["Access-Control-Max-Age"] = "600"
        return response

    @app.before_request
    def guard():
        host = (request.headers.get("Host") or "").lower()
        if host not in config.allowed_hosts:
            raise ApiError(403, "host_not_allowed", "Requests must target the loopback address of the lab service.")

        origin = request.headers.get("Origin")
        if origin is not None and origin not in config.allowed_origins:
            raise ApiError(403, "origin_not_allowed", "This origin may not call the lab service.")

        if request.method == "OPTIONS":
            return cors_headers(app.make_default_options_response())

        client = request.remote_addr or "local"
        if not limiter.allow(client):
            raise ApiError(429, "rate_limited", "Too many requests. Slow down.")
        if request.endpoint == "api.sign_in" and not sign_in_limiter.allow(client):
            raise ApiError(429, "rate_limited", "Too many sign-in attempts. Wait a minute.")

        if request.method == "POST" and request.content_length and not request.is_json:
            raise ApiError(415, "json_required", "Send request bodies as application/json.")

        if request.endpoint in PUBLIC_ENDPOINTS:
            return None
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        admin = sessions.get(token)
        if admin is None:
            raise ApiError(401, "unauthorized", "Sign in with a Papay admin account.")
        g.lab_token = token
        g.admin = admin
        return None

    @app.after_request
    def harden(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return cors_headers(response)

    @app.errorhandler(LabError)
    def api_error(err: LabError):
        body = {"error": {"code": err.code, "message": err.message}}
        if err.details:
            body["error"]["details"] = err.details
        return cors_headers(jsonify(body)), err.status

    @app.errorhandler(HTTPException)
    def http_error(err: HTTPException):
        codes = {404: "not_found", 405: "method_not_allowed", 413: "payload_too_large", 400: "bad_request"}
        messages = {404: "Endpoint not found.", 413: "Request body is too large."}
        body = {"error": {"code": codes.get(err.code, "http_error"), "message": messages.get(err.code, err.description)}}
        return cors_headers(jsonify(body)), err.code

    @app.errorhandler(Exception)
    def unexpected(err):  # pragma: no cover - safety net
        app.logger.exception("Unhandled lab service error: %s", err)
        return cors_headers(jsonify({"error": {"code": "internal_error", "message": "Unexpected lab service error."}})), 500
