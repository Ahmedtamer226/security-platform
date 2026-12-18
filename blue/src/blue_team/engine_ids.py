"""Small deterministic ID helpers shared by SOAR and integration code."""

from __future__ import annotations

import hashlib
import uuid


def deterministic_uuid4(*parts: str) -> str:
    """UUID v4-formatted ID derived from content: same input -> same ID (idempotent)."""
    digest = hashlib.sha256("|".join(parts).encode()).digest()[:16]
    return str(uuid.UUID(bytes=digest, version=4))


def short_rule_id(*parts: str) -> str:
    return "blue-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]
