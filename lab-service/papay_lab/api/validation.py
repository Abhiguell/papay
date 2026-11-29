"""Strict request validation: unknown fields, wrong types and out-of-range
values are rejected with a clear 400 response."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from flask import request

from ..security import ApiError

HEX32 = re.compile(r"^[a-f0-9]{32}$")
NAME_RE = re.compile(r"^[\w .,()'-]{3,60}$", re.UNICODE)
NOTE_RE = re.compile(r"^[\w .,()'/-]{0,120}$", re.UNICODE)
PAYMENT_REF_RE = re.compile(r"^PLAB-\d{6}-[A-F0-9]{6}$")


@dataclass(frozen=True)
class Field:
    kind: type
    required: bool = True
    min: int | None = None
    max: int | None = None
    pattern: re.Pattern | None = None
    choices: tuple | None = None
    nullable: bool = False


def json_body(schema: dict[str, Field]) -> dict[str, Any]:
    data = request.get_json(silent=True) if request.content_length else {}
    if data is None or not isinstance(data, dict):
        raise ApiError(400, "invalid_json", "Request body must be a JSON object.")
    unknown = sorted(set(data) - set(schema))
    if unknown:
        raise ApiError(400, "unknown_fields", f"Unknown fields: {', '.join(unknown)}.")
    out: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for name, f in schema.items():
        if name not in data or data[name] is None:
            if f.required and not (f.nullable and name in data):
                errors[name] = "This field is required."
            out[name] = None
            continue
        value = data[name]
        if f.kind is int:
            if isinstance(value, bool) or not isinstance(value, int):
                errors[name] = "Must be a whole number."
                continue
            if (f.min is not None and value < f.min) or (f.max is not None and value > f.max):
                errors[name] = f"Must be between {f.min} and {f.max}."
                continue
        elif f.kind is str:
            if not isinstance(value, str):
                errors[name] = "Must be text."
                continue
            value = value.strip()
            if (f.min is not None and len(value) < f.min) or (f.max is not None and len(value) > f.max):
                errors[name] = f"Must be {f.min} to {f.max} characters."
                continue
            if f.pattern and not f.pattern.match(value):
                errors[name] = "Contains characters that are not allowed."
                continue
        if f.choices and value not in f.choices:
            errors[name] = f"Must be one of: {', '.join(map(str, f.choices))}."
            continue
        out[name] = value
    if errors:
        raise ApiError(400, "validation_failed", "Some fields are invalid.", {"fields": errors})
    return out


def hex_id(value: str, label: str = "id") -> str:
    if not HEX32.match(value or ""):
        raise ApiError(400, "invalid_id", f"Invalid {label}.")
    return value


def query_int(name: str, default: int, low: int, high: int) -> int:
    raw = request.args.get(name)
    if raw is None:
        return default
    if not raw.isdigit():
        raise ApiError(400, "invalid_query", f"Query parameter '{name}' must be a number.")
    return max(low, min(high, int(raw)))
