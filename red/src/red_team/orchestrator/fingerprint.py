"""Canonical hashing for the agent loop (M03-01 ledger, M03-04 duplicate check).

The same approach as :func:`red_team.verification.replay.poc_digest`: canonical JSON
(sorted keys, compact separators, UTF-8 without escaping) hashed with SHA-256. Two
values that differ only in key order therefore hash the same; anything else differs.
A test pins that :func:`canonical_sha256` reproduces ``poc_digest`` exactly.

:func:`payload_fingerprint` identifies one attempt: a payload sent with one method to
one endpoint URL. The endpoint is identified by method and URL, not by its ASM id,
because ids are numbered per recon run (``ep-001`` can name different endpoints in two
maps). Only the hash is ever kept, never the payload.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Final

from red_team.models.common import HttpMethod

#: Bump when the fingerprint input changes, so old ledgers never match new hashes.
FINGERPRINT_VERSION: Final = 1


class FingerprintError(ValueError):
    """The value cannot be hashed canonically; the message never contains the value."""


def canonical_json(value: Any) -> bytes:
    """Canonical UTF-8 JSON of ``value``. NaN and infinities are refused (not JSON)."""
    try:
        text = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError):
        raise FingerprintError("value is not plain JSON data") from None
    return text.encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """Hex SHA-256 of :func:`canonical_json`."""
    return hashlib.sha256(canonical_json(value)).hexdigest()


def payload_fingerprint(method: HttpMethod | str, url: str, payload: Any) -> str:
    """The identity of sending ``payload`` with ``method`` to ``url``.

    ``payload`` is the request content the agent chose: a string, or JSON data such as
    a parameter mapping. Key order inside it does not matter.
    """
    try:
        verb = HttpMethod(method.upper() if isinstance(method, str) else method)
    except ValueError:
        raise FingerprintError("unsupported HTTP method") from None
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise FingerprintError("url must be an absolute http(s) URL")
    return canonical_sha256(
        {"v": FINGERPRINT_VERSION, "method": verb.value, "url": url, "payload": payload}
    )
