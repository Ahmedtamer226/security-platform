"""Signed approval evidence: HMAC-SHA256 over a canonical JSON decision record.

The signature proves the stored decision (who, what, when, why, and a hash of exactly what
was approved) has not been altered since the CISO made it. It is verifiable by anyone who
holds the server signing key; it is not a qualified electronic signature.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

ALGORITHM = "HMAC-SHA256"


def canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def content_hash(data: Any) -> str:
    return hashlib.sha256(canonical(data)).hexdigest()


def sign(key: bytes, payload: dict) -> str:
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()


def verify(key: bytes, payload: dict, signature: str) -> bool:
    return hmac.compare_digest(sign(key, payload), signature)
