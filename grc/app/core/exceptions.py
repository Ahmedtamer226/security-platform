"""Application errors that map to the shared error envelope.

Every error the GRC API returns has this shape (Shared Technical Standards §2):

    {"error": {"code": "schema_invalid", "message": "...", "field": "/cvss_score"}}

`field` is a JSON Pointer into the request body (or null). This module has no FastAPI
import so the validation code that raises these errors can be unit-tested on its own.
"""

from __future__ import annotations

from typing import Any

# Error codes frozen in the Shared Technical Standards. Keep this list in sync with them.
ERROR_CODES = frozenset(
    {
        "bad_json",
        "unauthorized",
        "forbidden",
        "not_found",
        "duplicate",
        "schema_invalid",
        "not_verified",
        "exercise_ended",
        "stale_revision",
        "internal",
        # GRC-internal codes for non-contract endpoints (human UI). Not used on API-01/03/04.
        "rate_limited",
        "payload_too_large",
        "conflict",
    }
)


class APIError(Exception):
    """An error that should be returned to the caller as the shared error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        field: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"Unknown error code: {code}")
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.field = field
        # Extra top-level keys, e.g. the stored record returned with a 409 duplicate.
        self.extra = extra or {}

    def to_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "error": {"code": self.code, "message": self.message, "field": self.field}
        }
        body.update(self.extra)
        return body


def schema_error(message: str, field: str | None) -> APIError:
    return APIError(422, "schema_invalid", message, field)


def not_found(message: str, field: str | None = None) -> APIError:
    return APIError(404, "not_found", message, field)


def json_pointer(loc: tuple[Any, ...] | list[Any]) -> str | None:
    """Convert a Pydantic error location into a JSON Pointer.

    ("body", "poc", "steps", 0, "url") -> "/poc/steps/0/url"
    The leading "body"/"query"/"path" segment is dropped.
    """
    parts = list(loc)
    if parts and parts[0] in ("body", "query", "path", "header"):
        parts = parts[1:]
    if not parts:
        return None
    escaped = [str(p).replace("~", "~0").replace("/", "~1") for p in parts]
    return "/" + "/".join(escaped)
