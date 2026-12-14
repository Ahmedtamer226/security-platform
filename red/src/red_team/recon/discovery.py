"""Shared recon discovery types and helpers (M02-01).

Every source (crawler, JavaScript extraction, OpenAPI import, HAR import) reports
what it found as these plain records; :mod:`red_team.recon.surface` merges them into
one Attack Surface Map. Records never hold secret values (cookie values, tokens,
credentials): only names, types and flags.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from red_team.models.asm import EndpointSource
from red_team.models.common import HttpMethod

#: Most authoritative first (merge rules: :mod:`red_team.recon.surface`).
SOURCE_PRECEDENCE: tuple[EndpointSource, ...] = (
    EndpointSource.OPENAPI,
    EndpointSource.HAR,
    EndpointSource.CRAWL,
    EndpointSource.JS,
)
SOURCE_RANK = {s: i for i, s in enumerate(SOURCE_PRECEDENCE)}
METHOD_ORDER = {m.value: i for i, m in enumerate(HttpMethod)}
SCHEMA_SOURCE_ORDER = {s: i for i, s in enumerate(EndpointSource)}
TEMPLATE_SEGMENT_RE = re.compile(r"^\{([^{}/]{1,256})\}$")
INT_RE = re.compile(r"-?\d{1,18}")
NUM_RE = re.compile(r"-?\d{1,18}\.\d{1,18}")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
MAX_URL_LENGTH = 2048


class ReconInputError(ValueError):
    """An input document (OpenAPI spec, HAR capture) is unusable as a whole."""


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """Something an importer skipped or could not use. Never carries secret values."""

    source: EndpointSource
    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class DiscoveredParam:
    name: str
    location: str
    type: str


@dataclass(frozen=True, slots=True)
class DiscoveredEndpoint:
    """One endpoint as one source saw it (absolute URL, no query; may hold ``{templates}``)."""

    method: str
    url: str
    source: EndpointSource
    content_type: str | None = None
    auth_required: bool = False
    params: tuple[DiscoveredParam, ...] = ()
    #: JS only: the method was not visible in the code, so GET was assumed.
    inferred_method: bool = False


@dataclass(frozen=True, slots=True)
class DiscoveredCookie:
    name: str
    http_only: bool
    secure: bool
    same_site: str | None
    source: EndpointSource


@dataclass(frozen=True, slots=True)
class DiscoveredForm:
    action: str
    method: str
    fields: tuple[str, ...]
    csrf: bool


@dataclass(frozen=True, slots=True)
class SessionEvidence:
    """One source's hint about how the target authenticates (no token values)."""

    source: EndpointSource
    auth_type: str  # jwt | cookie | basic
    token_location: str | None
    #: ``(method, url)`` of the request whose response issued the token, if known.
    endpoint: tuple[str, str] | None = None


# ---- helpers shared by the importers -----------------------------------------------------


def value_type(value: object) -> str:
    """ASM param type of an observed value (a JSON value, or a query-string text)."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        if INT_RE.fullmatch(value):
            return "integer"
        if NUM_RE.fullmatch(value):
            return "number"
        if value.lower() in ("true", "false"):
            return "boolean"
    return "string"


def json_type(value: object) -> str:
    """ASM param type of a decoded JSON value (a JSON string is always ``string``)."""
    return "string" if isinstance(value, str) or value is None else value_type(value)


def widen(a: str, b: str) -> str:
    """Join two observed types of one parameter within one source."""
    if a == b:
        return a
    if {a, b} == {"integer", "number"}:
        return "number"
    return "string"


def normalize_method(method: object) -> str | None:
    """Upper-case method if the ASM allows it (GET..OPTIONS), else ``None``."""
    if not isinstance(method, str):
        return None
    m = method.strip().upper()
    return m if m in METHOD_ORDER else None


def origin_of(url: str) -> tuple[str, str, int | None]:
    p = urlsplit(url)
    scheme = p.scheme.lower()
    try:
        port = p.port
    except ValueError:
        port = -1
    return scheme, (p.hostname or "").lower(), port or {"http": 80, "https": 443}.get(scheme)


def strip_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def template_names(url: str) -> list[str]:
    names = []
    for seg in urlsplit(url).path.split("/"):
        m = TEMPLATE_SEGMENT_RE.match(seg)
        if m:
            names.append(m.group(1))
    return names


def parse_set_cookie(header: str) -> tuple[str, bool, bool, str | None] | None:
    """``(name, http_only, secure, same_site)`` of one ``Set-Cookie``; the value is dropped."""
    first, *attrs = header.split(";")
    name = first.split("=", 1)[0].strip()
    if not name or len(name) > 256:
        return None
    flags = {a.split("=", 1)[0].strip().lower(): a.partition("=")[2].strip() for a in attrs}
    same_site = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(
        flags.get("samesite", "").lower()
    )
    return name, "httponly" in flags, "secure" in flags, same_site


def valid_endpoint_url(url: str) -> bool:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return False
    if any(c.isspace() for c in url):
        return False
    try:
        p = urlsplit(url)
        _ = p.port
    except ValueError:
        return False
    return p.scheme.lower() in ("http", "https") and bool(p.hostname)
