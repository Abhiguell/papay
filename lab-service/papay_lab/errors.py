"""Shared error type: every expected failure carries an HTTP status, a
machine-readable code and a human-readable message."""
from __future__ import annotations


class LabError(Exception):
    def __init__(self, status: int, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}
