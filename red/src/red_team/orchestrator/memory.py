"""M03-01 session and memory store for one exercise run (SRS M03-01, P0).

What the agent remembers across the turns of its reasoning loop:

* **session secrets**: cookies, JWTs and CSRF tokens, per host. These are secrets:
  they live in this object's memory only, every value is registered in the run's
  :class:`~red_team.reporting.secrets.SecretStore` (so the export guard refuses any
  Finding that carries one), and no repr, error, log line or snapshot ever contains
  one. The store refuses ``pickle``/``copy`` for the same reason;
* **discovered endpoints**: the ASM :class:`~red_team.models.asm.Endpoint` objects of
  this run, keyed by method and URL (ASM ids are numbered per recon run, so they are
  looked up but never used as identity);
* **past attempts**: one record per payload tried against an endpoint, with a fixed
  technique label and the outcome (``failed``, ``blocked``, ``error`` or ``candidate``).
  Only the :func:`~red_team.orchestrator.fingerprint.payload_fingerprint` is kept,
  never the payload, so the ledger can be logged and persisted safely.

**Persistence.** :meth:`MemoryStore.snapshot` returns the non-secret state (endpoints
and the attempt ledger) as plain JSON data, and :meth:`MemoryStore.from_snapshot`
rebuilds a store from it, for example after a restart. Secrets are never part of a
snapshot: a restarted run logs in again.

Every failure raises :class:`MemoryStoreError` with a fixed code, never a value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from pydantic import TypeAdapter, ValidationError

from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.common import HttpMethod, UuidV4
from red_team.orchestrator.fingerprint import FingerprintError, payload_fingerprint
from red_team.reporting.secrets import SecretStore

SNAPSHOT_VERSION: Final = 1
MAX_SECRET_LENGTH: Final = 8192
DEFAULT_MAX_ENDPOINTS: Final = 5_000
DEFAULT_MAX_ATTEMPTS: Final = 50_000

_RUN_ID = TypeAdapter(UuidV4)
#: lowercase host name or IPv4 address, optional port
_HOST_RE = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"(?::[0-9]{1,5})?"
)
#: RFC 9110 token characters: valid cookie and header-field names
_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}")
#: visible ASCII only: no space, no control character, nothing that changes a header
_VALUE_RE = re.compile(r"[\x21-\x7e]+")
_JWT_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_TECHNIQUE_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")


class MemoryStoreError(ValueError):
    """A memory operation was refused; ``code`` is fixed text and holds no value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SecretKind(StrEnum):
    COOKIE = "cookie"
    JWT = "jwt"
    CSRF = "csrf"


class AttemptOutcome(StrEnum):
    FAILED = "failed"  # the target answered; the payload did not work
    BLOCKED = "blocked"  # refused before sending (scope, governor) or by a WAF-like reply
    ERROR = "error"  # transport error or timeout: says nothing about the payload
    CANDIDATE = "candidate"  # looked successful; a PoC candidate for R1 verification


@dataclass(frozen=True, slots=True)
class SecretRef:
    """Where a secret is filed. Safe to show: it never holds the value."""

    kind: SecretKind
    host: str
    name: str


@dataclass(frozen=True, slots=True)
class Attempt:
    seq: int
    fingerprint: str
    method: HttpMethod
    url: str
    technique: str
    outcome: AttemptOutcome


def check_technique(technique: object) -> str:
    """A technique label: a short fixed identifier such as ``xss.reflected``, never free text."""
    if not isinstance(technique, str) or not _TECHNIQUE_RE.fullmatch(technique):
        raise MemoryStoreError("invalid_technique")
    return technique


def _host(host: object) -> str:
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host.lower()) or len(host) > 260:
        raise MemoryStoreError("invalid_host")
    return host.lower()


def _key(endpoint: Endpoint) -> tuple[HttpMethod, str]:
    return endpoint.method, endpoint.url


class MemoryStore:
    """Everything the agent remembers during one exercise run (module docstring)."""

    __slots__ = (
        "_attempts",
        "_by_id",
        "_endpoints",
        "_max_attempts",
        "_max_endpoints",
        "_run_id",
        "_secrets",
        "_store",
        "_tried",
    )

    def __init__(
        self,
        exercise_run_id: str,
        secrets: SecretStore,
        *,
        max_endpoints: int = DEFAULT_MAX_ENDPOINTS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ) -> None:
        try:
            self._run_id = str(_RUN_ID.validate_python(exercise_run_id))
        except ValidationError:
            raise MemoryStoreError("invalid_exercise_run_id") from None
        if not isinstance(secrets, SecretStore):
            raise TypeError("MemoryStore needs the run's SecretStore")
        self._store = secrets
        self._max_endpoints = max_endpoints
        self._max_attempts = max_attempts
        self._secrets: dict[SecretRef, str] = {}
        self._endpoints: dict[tuple[HttpMethod, str], Endpoint] = {}
        self._by_id: dict[str, tuple[HttpMethod, str]] = {}
        self._attempts: list[Attempt] = []
        self._tried: set[str] = set()

    @property
    def exercise_run_id(self) -> str:
        return self._run_id

    def __repr__(self) -> str:
        return (
            f"MemoryStore(run={self._run_id}, secrets={len(self._secrets)}, "
            f"endpoints={len(self._endpoints)}, attempts={len(self._attempts)})"
        )

    def __reduce_ex__(self, protocol: object) -> Any:
        # pickle, copy and deepcopy all go through here: the store holds live secrets
        raise TypeError("MemoryStore holds secrets and is never copied or serialized")

    # ---- session secrets -----------------------------------------------------------

    def put_secret(self, kind: SecretKind, host: str, name: str, value: str) -> SecretRef:
        """File a cookie, JWT or CSRF token received from ``host``; replaces an older one."""
        kind = SecretKind(kind)
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise MemoryStoreError("invalid_secret_name")
        if (
            not isinstance(value, str)
            or len(value) > MAX_SECRET_LENGTH
            or not _VALUE_RE.fullmatch(value)
            or (kind is SecretKind.JWT and not _JWT_RE.fullmatch(value))
        ):
            raise MemoryStoreError("invalid_secret_value")
        ref = SecretRef(kind, _host(host), name)
        self._store.add(value)  # registered before it is usable anywhere
        self._secrets[ref] = value
        return ref

    def get_secret(self, kind: SecretKind, host: str, name: str) -> str | None:
        return self._secrets.get(SecretRef(SecretKind(kind), _host(host), name))

    def secret_refs(self, host: str | None = None) -> tuple[SecretRef, ...]:
        """Where secrets are filed (never the values), optionally for one host."""
        wanted = None if host is None else _host(host)
        return tuple(r for r in self._secrets if wanted is None or r.host == wanted)

    def cookies_for(self, host: str) -> dict[str, str]:
        """The cookies to send to ``host``, by name."""
        wanted = _host(host)
        return {
            r.name: v
            for r, v in self._secrets.items()
            if r.kind is SecretKind.COOKIE and r.host == wanted
        }

    def discard_secrets(self, host: str) -> int:
        """Forget every secret for ``host`` (session ended). They stay in the SecretStore."""
        wanted = _host(host)
        gone = [r for r in self._secrets if r.host == wanted]
        for ref in gone:
            del self._secrets[ref]
        return len(gone)

    # ---- discovered endpoints ------------------------------------------------------

    def add_surface(self, asm: AttackSurfaceMap) -> int:
        """Merge a recon result of this run; returns how many endpoints were new."""
        if not isinstance(asm, AttackSurfaceMap):
            raise TypeError("add_surface needs an AttackSurfaceMap")
        if str(asm.exercise_run_id) != self._run_id:
            raise MemoryStoreError("exercise_run_mismatch")
        return sum(self.add_endpoint(endpoint) for endpoint in asm.endpoints)

    def add_endpoint(self, endpoint: Endpoint) -> bool:
        """Remember ``endpoint``; a newer map's version of the same method+URL replaces it."""
        if not isinstance(endpoint, Endpoint):
            raise TypeError("add_endpoint needs an Endpoint")
        key = _key(endpoint)
        new = key not in self._endpoints
        if new and len(self._endpoints) >= self._max_endpoints:
            raise MemoryStoreError("memory_full")
        self._endpoints[key] = endpoint.model_copy(deep=True)
        self._by_id[endpoint.id] = key
        return new

    def endpoints(self) -> tuple[Endpoint, ...]:
        return tuple(e.model_copy(deep=True) for e in self._endpoints.values())

    def endpoint(self, endpoint_id: str) -> Endpoint | None:
        """The endpoint the most recent map numbered ``endpoint_id``."""
        key = self._by_id.get(endpoint_id)
        return None if key is None else self._endpoints[key].model_copy(deep=True)

    # ---- past attempts -------------------------------------------------------------

    def _fingerprint(self, endpoint: Endpoint, payload: Any) -> str:
        if not isinstance(endpoint, Endpoint):
            raise TypeError("attempts need an Endpoint")
        if _key(endpoint) not in self._endpoints:
            raise MemoryStoreError("unknown_endpoint")
        try:
            return payload_fingerprint(endpoint.method, endpoint.url, payload)
        except FingerprintError:
            raise MemoryStoreError("invalid_payload") from None

    def has_tried(self, endpoint: Endpoint, payload: Any) -> bool:
        return self._fingerprint(endpoint, payload) in self._tried

    def record_attempt(
        self, endpoint: Endpoint, payload: Any, *, technique: str, outcome: AttemptOutcome
    ) -> Attempt:
        """Log that ``payload`` was tried on ``endpoint``. The payload itself is not kept."""
        fingerprint = self._fingerprint(endpoint, payload)
        check_technique(technique)
        outcome = AttemptOutcome(outcome)
        if len(self._attempts) >= self._max_attempts:
            raise MemoryStoreError("memory_full")
        attempt = Attempt(
            len(self._attempts) + 1, fingerprint, endpoint.method, endpoint.url, technique, outcome
        )
        self._attempts.append(attempt)
        self._tried.add(fingerprint)
        return attempt

    def attempts(
        self, endpoint: Endpoint | None = None, outcome: AttemptOutcome | None = None
    ) -> tuple[Attempt, ...]:
        key = None if endpoint is None else _key(endpoint)
        return tuple(
            a
            for a in self._attempts
            if (key is None or (a.method, a.url) == key)
            and (outcome is None or a.outcome is outcome)
        )

    def failed_attempts(self, endpoint: Endpoint | None = None) -> tuple[Attempt, ...]:
        return self.attempts(endpoint, AttemptOutcome.FAILED)

    # ---- persistence (non-secret state only) ---------------------------------------

    def snapshot(self) -> dict[str, Any]:
        """Endpoints and the attempt ledger as plain JSON data. Never any secret."""
        return {
            "snapshot_version": SNAPSHOT_VERSION,
            "exercise_run_id": self._run_id,
            "endpoints": [e.model_dump(mode="json") for e in self._endpoints.values()],
            "attempts": [
                {
                    "seq": a.seq,
                    "fingerprint": a.fingerprint,
                    "method": a.method.value,
                    "url": a.url,
                    "technique": a.technique,
                    "outcome": a.outcome.value,
                }
                for a in self._attempts
            ],
        }

    @classmethod
    def from_snapshot(cls, data: Any, secrets: SecretStore, **limits: int) -> MemoryStore:
        """Rebuild a store from :meth:`snapshot` output. It starts with no secrets."""
        try:
            if data["snapshot_version"] != SNAPSHOT_VERSION:
                raise MemoryStoreError("unsupported_snapshot")
            store = cls(data["exercise_run_id"], secrets, **limits)
            for raw in data["endpoints"]:
                store.add_endpoint(Endpoint.model_validate(raw))
            for seq, raw in enumerate(data["attempts"], 1):
                store._restore_attempt(seq, raw)
        except MemoryStoreError:
            raise
        except (KeyError, TypeError, ValueError, ValidationError):
            raise MemoryStoreError("invalid_snapshot") from None
        return store

    def _restore_attempt(self, seq: int, raw: dict[str, Any]) -> None:
        if set(raw) != {"seq", "fingerprint", "method", "url", "technique", "outcome"}:
            raise MemoryStoreError("invalid_snapshot")
        method = HttpMethod(raw["method"])
        if (
            raw["seq"] != seq
            or not isinstance(raw["fingerprint"], str)
            or not _FINGERPRINT_RE.fullmatch(raw["fingerprint"])
            or not isinstance(raw["technique"], str)
            or not _TECHNIQUE_RE.fullmatch(raw["technique"])
            or (method, raw["url"]) not in self._endpoints
        ):
            raise MemoryStoreError("invalid_snapshot")
        if len(self._attempts) >= self._max_attempts:
            raise MemoryStoreError("memory_full")
        attempt = Attempt(
            seq,
            raw["fingerprint"],
            method,
            raw["url"],
            raw["technique"],
            AttemptOutcome(raw["outcome"]),
        )
        self._attempts.append(attempt)
        self._tried.add(attempt.fingerprint)
