"""Guarded discovery and retrieval of OpenAPI documents served by a target (M02-01).

Fetched documents go into the existing importer (:func:`~red_team.recon.openapi.import_openapi`)
and from there into the deterministic merge, exactly like operator-supplied files.

**Where it looks** (GET only, at most :data:`MAX_CANDIDATES` documents per target):

* the well-known paths in :data:`WELL_KNOWN_PATHS`, on the target's own origin;
* URLs the crawl fetched on that origin whose last path segment names a spec
  (``openapi``, ``swagger``, ``api-docs``, optionally ``.json``/``.yaml``/``.yml``).

**Security behaviour**

* **One network path.** The client is built with
  :func:`~red_team.scope.build_scoped_client` (pinned transport, or a test mock):
  every request is URL-checked, Host-checked, IP-pinned and carries the API-02
  headers. There is no other client.
* **Target origin only.** Candidates on another origin are never requested, even if
  that origin is in scope: each target's recon stays its own.
* **Redirects.** Not followed automatically. Each ``Location`` (at most
  :data:`MAX_REDIRECTS` hops) must stay on the target's origin and is then requested
  as a new request through the guard, so it is validated, Host-checked and pinned again.
* **Limits.** :data:`FETCH_TIMEOUT` per network operation, a :data:`DOCUMENT_DEADLINE_S`
  deadline for the whole document (checked while streaming, so a slow trickle cannot
  hold it), :data:`MAX_DOCUMENT_BYTES` after content decoding, and status 200 only.
* **Content types.** JSON (``application/json``, ``application/openapi+json``,
  ``application/vnd.oai.openapi+json``, ``+json`` suffixes) and YAML
  (``application/yaml``, ``application/x-yaml``, ``text/yaml``, ``text/x-yaml``,
  ``application/vnd.oai.openapi``). ``text/plain`` only for a path ending in
  ``.json``/``.yaml``/``.yml``. UTF-8 only (a BOM is tolerated). Anything else is refused
  unparsed.
* **No remote references.** The fetcher requests the candidate URLs only. ``$ref``
  values inside a document are never fetched; the importer resolves local
  ``#/...`` references only.
* **Nothing sensitive in diagnostics.** A diagnostic names the masked path
  (:func:`~red_team.scope.errors.safe_url_for_log`, no host, query or token segment)
  and a fixed reason code. Response bodies, header values and parser messages that could
  quote the document never appear. Nothing is logged here beyond counts.
* **Failure isolation.** A missing, invalid or unavailable document becomes a
  diagnostic; the target's crawl and other sources are untouched. A guard refusal is
  returned in :attr:`SpecFetchResult.refused` so the orchestrator applies its
  fail-closed rule (an address-level refusal ends the target as ``scope_violation``).
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from red_team.models.asm import EndpointSource
from red_team.recon.discovery import Diagnostic, ReconInputError, origin_of, strip_query
from red_team.recon.openapi import OpenApiImport, import_openapi, parse_openapi_text
from red_team.scope import (
    AttackStage,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
    build_scoped_client,
)
from red_team.scope.errors import safe_url_for_log

log = logging.getLogger(__name__)

WELL_KNOWN_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/swagger/v1/swagger.json",
)
MAX_CANDIDATES = 12
MAX_REDIRECTS = 3
MAX_DOCUMENT_BYTES = 2_097_152  # 2 MiB: generous for a spec, small next to the 5 MiB file cap
FETCH_TIMEOUT = httpx.Timeout(5.0, connect=3.0)
DOCUMENT_DEADLINE_S = 10.0

_SPEC_NAME_RE = re.compile(r"(?:openapi|swagger|api-docs)(?:\.(?:json|ya?ml))?", re.IGNORECASE)
_JSON_TYPES = frozenset(
    {"application/json", "application/openapi+json", "application/vnd.oai.openapi+json"}
)
_YAML_TYPES = frozenset(
    {
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
        "application/vnd.oai.openapi",
    }
)
_TEXT_SUFFIXES = (".json", ".yaml", ".yml")
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_SRC = EndpointSource.OPENAPI


class _SkipError(Exception):
    """One candidate could not be used; ``code`` is a fixed reason."""

    def __init__(self, code: str, quiet: bool = False) -> None:
        self.code = code
        self.quiet = quiet  # a 404 on a probe is expected, not worth a diagnostic


@dataclass(slots=True)
class SpecFetchResult:
    imports: list[OpenApiImport] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)  # guard reason codes
    requested: int = 0  # HTTP requests sent (redirect hops included)
    candidates: int = 0
    documents: int = 0  # imported

    def counts(self) -> dict[str, object]:
        return {
            "candidates": self.candidates,
            "requests": self.requested,
            "documents": self.documents,
            "refused": sorted(set(self.refused)),
        }


def _masked_path(url: str) -> str:
    """Path for diagnostics: no scheme, host, query, userinfo or token-shaped segment."""
    safe = safe_url_for_log(url)
    path = urlsplit(safe).path if "://" in safe else safe
    return (path or "/")[:200]


def candidate_urls(target: str, crawled: Iterable[str] = ()) -> list[str]:
    """Well-known paths, then spec-named URLs the crawl fetched, on the target's origin."""
    origin = origin_of(target)
    found = [urljoin(target, p) for p in WELL_KNOWN_PATHS]
    for url in crawled:
        clean = strip_query(url)
        segments = [s for s in urlsplit(clean).path.split("/") if s]
        if origin_of(clean) == origin and segments and _SPEC_NAME_RE.fullmatch(segments[-1]):
            found.append(clean)
    return list(dict.fromkeys(found))[:MAX_CANDIDATES]


class OpenApiFetcher:
    """Fetches spec documents for one target through the scope-guarded client."""

    def __init__(
        self,
        guard: ScopeGuard,
        correlation: CorrelationContext,
        *,
        inner: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        min_interval_s: float = 0.1,
    ) -> None:
        if correlation.stage is not AttackStage.RECON:
            raise ValueError("OpenAPI discovery runs in the recon stage")
        self._client = build_scoped_client(
            guard, inner, correlation=correlation, follow_redirects=False, timeout=FETCH_TIMEOUT
        )
        self._sleep = sleep
        self._clock = clock
        self._interval = min_interval_s

    def __enter__(self) -> OpenApiFetcher:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def fetch_all(self, target: str, candidates: Iterable[str]) -> SpecFetchResult:
        result = SpecFetchResult()
        origin = origin_of(target)
        seen_documents: set[str] = set()
        for url in candidates:
            result.candidates += 1
            path = _masked_path(url)
            try:
                if origin_of(url) != origin:
                    raise _SkipError("off_origin")  # never requested
                text = self._fetch(url, origin, result)
                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                if digest in seen_documents:
                    continue  # the same document under another path
                seen_documents.add(digest)
                try:
                    document = parse_openapi_text(text)
                    imported = import_openapi(document, target=target)
                except ReconInputError as exc:  # fixed texts, never document content
                    raise _SkipError(f"invalid_document: {exc}") from None
                result.imports.append(imported)
                result.documents += 1
            except _SkipError as skip:
                if not skip.quiet:
                    result.diagnostics.append(
                        Diagnostic(_SRC, "spec_fetch", f"{path}: {skip.code}")
                    )
            except OutOfScopeError as exc:
                reason = exc.decision.reason.value
                result.refused.append(reason)
                result.diagnostics.append(
                    Diagnostic(_SRC, "spec_fetch", f"{path}: refused:{reason}")
                )
        log.info(
            "openapi_discovery candidates=%d requests=%d documents=%d refused=%d",
            result.candidates,
            result.requested,
            result.documents,
            len(result.refused),
        )
        return result

    # ---- one document ---------------------------------------------------------------------

    def _fetch(self, url: str, origin: tuple[str, str, int | None], result: SpecFetchResult) -> str:
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            if result.requested:
                self._sleep(self._interval)
            result.requested += 1
            status, location, ctype, body = self._get(current)
            if status in _REDIRECTS and location:
                if hop == MAX_REDIRECTS:
                    raise _SkipError("too_many_redirects")
                nxt = urljoin(current, location)
                if (
                    urlsplit(nxt).scheme.lower() not in ("http", "https")
                    or origin_of(nxt) != origin
                ):
                    raise _SkipError("redirect_off_origin")  # not requested
                current = nxt
                continue
            if status == 404:
                raise _SkipError("not_found", quiet=True)
            if status != 200:
                raise _SkipError(f"http_{status}")
            return self._decode(current, ctype, body)
        raise _SkipError("too_many_redirects")  # pragma: no cover - loop always returns or raises

    def _get(self, url: str) -> tuple[int, str | None, str, bytes]:
        start = self._clock()
        try:
            with self._client.stream("GET", url, headers={"accept": _ACCEPT}) as response:
                status = response.status_code
                location = response.headers.get("location")
                ctype = response.headers.get("content-type", "")
                if status != 200:
                    return status, location, ctype, b""  # body of a non-200 is never read
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_DOCUMENT_BYTES:
                        raise _SkipError("too_large")
                    if self._clock() - start > DOCUMENT_DEADLINE_S:
                        raise _SkipError("timeout")
                    chunks.append(chunk)
                if self._clock() - start > DOCUMENT_DEADLINE_S:
                    raise _SkipError("timeout")
                return status, location, ctype, b"".join(chunks)
        except httpx.TimeoutException:
            raise _SkipError("timeout") from None
        except httpx.InvalidURL:  # httpx builds next_request from a malformed Location
            raise _SkipError("redirect_off_origin") from None
        except httpx.HTTPError as exc:
            raise _SkipError(f"unavailable:{type(exc).__name__}") from None

    @staticmethod
    def _decode(url: str, content_type: str, body: bytes) -> str:
        media, _, params = content_type.partition(";")
        media = media.strip().lower()
        charset = ""
        for param in params.split(";"):
            key, _, value = param.partition("=")
            if key.strip().lower() == "charset":
                charset = value.strip().strip('"').lower()
        is_json = media in _JSON_TYPES or (
            media.startswith("application/") and media.endswith("+json")
        )
        plain_ok = media == "text/plain" and urlsplit(url).path.lower().endswith(_TEXT_SUFFIXES)
        if not (is_json or media in _YAML_TYPES or plain_ok):
            raise _SkipError("unsupported_content_type")
        if charset not in ("", "utf-8", "utf8"):
            raise _SkipError("unsupported_charset")
        try:
            return body.decode("utf-8").removeprefix("﻿")
        except UnicodeDecodeError:
            raise _SkipError("invalid_encoding") from None


_ACCEPT = (
    "application/vnd.oai.openapi+json, application/json;q=0.9, "
    "application/vnd.oai.openapi, application/yaml;q=0.8, text/yaml;q=0.7, text/plain;q=0.1"
)


def fetch_target_openapi(
    guard: ScopeGuard,
    correlation: CorrelationContext,
    target: str,
    *,
    crawled: Iterable[str] = (),
    inner: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    min_interval_s: float = 0.1,
) -> SpecFetchResult:
    """Discover and fetch the target's OpenAPI documents (see the module docstring)."""
    with OpenApiFetcher(
        guard, correlation, inner=inner, sleep=sleep, clock=clock, min_interval_s=min_interval_s
    ) as fetcher:
        return fetcher.fetch_all(target, candidate_urls(target, crawled))
