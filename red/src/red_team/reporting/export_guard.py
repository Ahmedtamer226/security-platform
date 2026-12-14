"""Export guard: the last Red step before a Finding leaves for GRC (ADR-004). Red-internal.

Two entry points, matching the retry-queue order of ADR-004 ("Export guard", item 5):

* :func:`prepare_for_queue` - before queuing and before the first send. Dumps the
  Finding to JSON **once** and runs every check on those bytes, including D7
  check 1 against the run's in-memory :class:`SecretStore`. The returned bytes
  are what Red queues and sends; they are never re-serialized.
* :func:`check_before_send` - before every send, including after a restart.
  The same checks on the same bytes, except D7 check 1 (the run's secret store
  no longer exists after a restart).

Checks, in order:

1. size cap: at most 1 MiB of UTF-8 JSON (Q3);
2. runtime re-validation with ``Finding.model_validate_json`` (no runtime JSON
   Schema). This also re-applies D7 check 2, the PoC sensitive-header rule;
3. no 0.0-score finding (D6, Q8);
4. D7 checks 1 (optional), 3, 4, 5 on every string in the document, object keys
   included (the PoC step bodies are the only open objects).

Every failure raises :class:`ExportRejectedError` with an error code and the JSON path
of the offending value, never the value itself. The original exception is not
chained, so a traceback cannot carry the value into a log either.

No network access, no disk access: the API-03 client and its on-disk queue are
a later step (ADR-004 step 8).
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Iterator
from enum import StrEnum
from typing import Any

from pydantic import ValidationError

from red_team.models.finding import Finding

#: Q3: largest request body Red sends and GRC accepts.
MAX_FINDING_BYTES = 1_048_576
#: D7 check 1: shorter captured values are skipped (too likely to occur by chance).
MIN_SECRET_LENGTH = 8


class RejectCode(StrEnum):
    PAYLOAD_TOO_LARGE = "payload_too_large"
    INVALID_FINDING = "invalid_finding"
    ZERO_SCORE = "zero_score"
    CAPTURED_VALUE = "captured_value"  # D7 check 1: run secret store
    JWT = "jwt"  # D7 check 3
    CREDENTIAL_TEXT = "credential_text"  # D7 check 4
    PRIVATE_KEY = "private_key"  # D7 check 5


class ExportRejectedError(Exception):
    """The Finding must not leave Red. Carries a code and a JSON path, never a value."""

    def __init__(self, code: RejectCode, path: str = "$") -> None:
        super().__init__(f"{code.value} at {path}")
        self.code = code
        self.path = path


class SecretStore:
    """D7 check 1: secrets Red received during one run, kept in memory only [PLAN p.15].

    Holds **response-derived secrets only** (ADR-004 D7, "Secret store contents"):
    session tokens, JWTs, cookies, CSRF tokens, API keys and similar values Red
    received from the target. Red's own synthetic lab login credentials, sent in
    requests, are never added, even if a response echoes them: a chained PoC carries
    them in its login-step body by approved design [STD s.6.2], and check 1 would
    otherwise reject every such finding. The store cannot see where a value came
    from, so the code that fills it applies this rule.

    The store never prints its values: ``repr`` shows only how many it holds.
    """

    __slots__ = ("_values",)

    def __init__(self, values: Iterable[str] = ()) -> None:
        self._values: set[str] = set()
        for value in values:
            self.add(value)

    def add(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("secret values are strings")
        if len(value) >= MIN_SECRET_LENGTH:
            self._values.add(value)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"SecretStore(<{len(self._values)} values>)"

    def found_in(self, text: str) -> bool:
        return any(value in text for value in self._values)


# ---- D7 patterns ---------------------------------------------------------------------

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

#: Runs of base64url segments joined by dots; each window of three is a JWT candidate.
#: Linear time on any input: the lookbehind starts a match only at the start of a
#: run and the possessive quantifiers never backtrack. Without both, a long run
#: with no dot (up to the 1 MiB cap) is rescanned from every position - quadratic.
_DOTTED_RUN_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]++(?:\.[A-Za-z0-9_-]*+)+")

_CREDENTIAL = r"[A-Za-z0-9\-._~+/]{16,}=*"
_CREDENTIAL_TEXT_RES = (
    re.compile(rf"\b(?:Bearer|Basic)[ \t]+({_CREDENTIAL})", re.IGNORECASE),
    re.compile(rf"\bAuthorization:[ \t]*({_CREDENTIAL})", re.IGNORECASE),
)
#: Check 4 (c): ``Cookie:`` / ``Set-Cookie:`` followed by a name=value pair.
_COOKIE_TEXT_RE = re.compile(r"\b(?:Set-)?Cookie:[ \t]*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=[^\s;,]+", re.I)
_CREDENTIAL_MARKERS = frozenset("0123456789-._~+/=")


def _is_credential_shaped(value: str) -> bool:
    # A sentence-final period is punctuation, not part of the value.
    value = value.rstrip(".")
    return len(value) >= 16 and any(ch in _CREDENTIAL_MARKERS for ch in value)


def _b64url_json_object(segment: str) -> Any:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        return json.loads(raw)
    except (binascii.Error, ValueError):  # UnicodeDecodeError is a ValueError
        return None


def _has_jwt(text: str) -> bool:
    """Check 3: three base64url segments, the first decoding to a JSON object with ``alg``."""
    for run in _DOTTED_RUN_RE.finditer(text):
        parts = run.group().split(".")
        for i in range(len(parts) - 2):
            if not parts[i] or not parts[i + 1]:
                continue
            header = _b64url_json_object(parts[i])
            if isinstance(header, dict) and "alg" in header:
                return True
    return False


def _has_credential_text(text: str) -> bool:
    """Check 4, for free-text fields only."""
    for pattern in _CREDENTIAL_TEXT_RES:
        if any(_is_credential_shaped(m.group(1)) for m in pattern.finditer(text)):
            return True
    return _COOKIE_TEXT_RE.search(text) is not None


def _is_free_text(path: tuple[str | int, ...]) -> bool:
    """Check 4 scope: title, evidence.detail, chain descriptions, SARIF message text.

    The SARIF message text equals ``title`` (a Finding model rule), so for a valid
    finding the title is always reported first; it stays listed for completeness.
    """
    match path:
        case (
            ("title",)
            | ("evidence", "detail")
            | ("poc", "evidence", "detail")
            | ("chain_steps", int(), "description")
            | ("sarif", "runs", int(), "results", int(), "message", "text")
        ):
            return True
    return False


def _strings(node: Any, path: tuple[str | int, ...] = ()) -> Iterator[tuple[tuple, str, str]]:
    """Every string in a parsed JSON document, object keys included, each with its path.

    Yields ``(path, text, reported_path)``. For an object key the reported path is
    the containing object plus ``[<key>]``: the key itself may be the secret, so it
    must not appear in the error. Keys come before their values, so a secret-bearing
    key is reported before any path that would pass through it.
    """
    if isinstance(node, str):
        yield path, node, _json_path(path)
    elif isinstance(node, dict):
        for key, value in node.items():
            yield (*path, key), key, _json_path(path) + "[<key>]"
            yield from _strings(value, (*path, key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _strings(value, (*path, i))


def _json_path(path: Iterable[str | int]) -> str:
    out = "$"
    for part in path:
        if isinstance(part, int):
            out += f"[{part}]"
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", part):
            out += f".{part}"
        else:
            out += f"[{json.dumps(part)}]"
    return out


# ---- the guard -----------------------------------------------------------------------


def _validate(data: bytes) -> Finding:
    if len(data) > MAX_FINDING_BYTES:
        raise ExportRejectedError(RejectCode.PAYLOAD_TOO_LARGE)
    try:
        finding = Finding.model_validate_json(data)
    except ValidationError as exc:
        loc = exc.errors(include_input=False, include_url=False)[0]["loc"]
        raise ExportRejectedError(RejectCode.INVALID_FINDING, _json_path(loc)) from None
    if finding.cvss_score == 0:
        raise ExportRejectedError(RejectCode.ZERO_SCORE, "$.cvss_score")
    return finding


def _scan(data: bytes, secrets: SecretStore | None) -> None:
    for path, text, where in _strings(json.loads(data)):
        if secrets is not None and secrets.found_in(text):
            raise ExportRejectedError(RejectCode.CAPTURED_VALUE, where)
        if _PRIVATE_KEY_RE.search(text):
            raise ExportRejectedError(RejectCode.PRIVATE_KEY, where)
        if _has_jwt(text):
            raise ExportRejectedError(RejectCode.JWT, where)
        if _is_free_text(path) and _has_credential_text(text):
            raise ExportRejectedError(RejectCode.CREDENTIAL_TEXT, where)


def prepare_for_queue(finding: Finding, secrets: SecretStore) -> bytes:
    """Serialize once and run the full guard, D7 check 1 included. Returns the bytes to send."""
    if not isinstance(finding, Finding):
        raise TypeError("prepare_for_queue needs a Finding")
    if not isinstance(secrets, SecretStore):
        raise TypeError("prepare_for_queue needs the run's SecretStore")
    data = finding.model_dump_json().encode("utf-8")
    _validate(data)
    _scan(data, secrets)
    return data


def check_before_send(data: bytes) -> Finding:
    """Re-check queued bytes before a send (no D7 check 1). Send ``data`` itself, unchanged."""
    if not isinstance(data, bytes):
        raise TypeError("check_before_send needs the queued bytes")
    finding = _validate(data)
    _scan(data, None)
    return finding
