"""Request security for the local lab API.

Layers, applied to every request:

1. Host header allow-list (defeats DNS-rebinding from malicious web pages).
2. Origin allow-list for browser requests (CORS only for Papay's local origins).
3. Bearer token obtained by pairing with the code printed in the terminal.
4. Per-client rate limiting and a maximum request body size.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import Flask, g, jsonify, request

from werkzeug.exceptions import HTTPException

from .config import LabConfig
from .errors import LabError

PUBLIC_ENDPOINTS = {"api.health", "api.pair"}


class ApiError(LabError):
    """Error raised by the HTTP layer."""


class TokenStore:
    """In-memory bearer tokens. They vanish when the service stops."""

    def __init__(self, ttl_seconds: int):
        self.ttl = ttl_seconds
        self._tokens: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def issue(self) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._tokens[self._digest(token)] = time.time() + self.ttl
        return token, self.ttl

    def valid(self, token: str) -> bool:
        if not token or len(token) > 200:
            return False
        key = self._digest(token)
        with self._lock:
            expiry = self._tokens.get(key)
            if expiry is None:
                return False
            if expiry < time.time():
                del self._tokens[key]
                return False
            return True

    def revoke(self, token: str) -> None:
        with self._lock:
            self._tokens.pop(self._digest(token), None)


class PairingGuard:
    """Checks the pairing code and locks out repeated wrong guesses."""

    MAX_FAILURES = 5
    LOCKOUT_SECONDS = 60

    def __init__(self, code: str):
        self._code = code.upper()
        self._failures = 0
        self._locked_until = 0.0
        self._lock = threading.Lock()

    def check(self, candidate: str) -> bool:
        with self._lock:
            now = time.time()
            if now < self._locked_until:
                raise ApiError(429, "pairing_locked", "Too many wrong pairing codes. Wait one minute and try again.")
            ok = hmac.compare_digest(candidate.strip().upper().encode(), self._code.encode())
            if ok:
                self._failures = 0
                return True
            self._failures += 1
            if self._failures >= self.MAX_FAILURES:
                self._failures = 0
                self._locked_until = now + self.LOCKOUT_SECONDS
            return False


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
    tokens = TokenStore(config.token_ttl_seconds)
    pairing = PairingGuard(config.pairing_code)
    limiter = RateLimiter(config.rate_limit_per_minute)
    app.extensions["lab_tokens"] = tokens
    app.extensions["lab_pairing"] = pairing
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

        if request.method == "POST" and request.content_length and not request.is_json:
            raise ApiError(415, "json_required", "Send request bodies as application/json.")

        if request.endpoint in PUBLIC_ENDPOINTS:
            return None
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not tokens.valid(token):
            raise ApiError(401, "unauthorized", "Pair this browser with the lab service first.")
        g.lab_token = token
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
