"""Remove secret-looking keys before anything is stored in the audit log or logged."""

from __future__ import annotations

from typing import Any

SECRET_HINTS = ("token", "password", "authorization", "cookie", "secret", "api_key", "apikey")


def scrub(value: Any) -> Any:
    """Recursively drop dict keys whose name suggests a secret."""
    if isinstance(value, dict):
        return {
            k: scrub(v)
            for k, v in value.items()
            if not any(hint in str(k).lower() for hint in SECRET_HINTS)
        }
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value
