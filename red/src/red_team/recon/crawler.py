"""Recon crawler, first milestone (SRS M02-01; team plan Step 2 and Red data flow).

Crawls one in-scope target and returns its Attack Surface Map (shared ASM contract,
``source: "crawl"`` on every item). JS parsing, OpenAPI and HAR import come next.

Safety rules:

* **Only through the scope guard.** The crawler builds its own client with
  :func:`~red_team.scope.build_scoped_client`, so every request (redirects included)
  passes the URL check, the ``Host`` check, connect-time IP pinning, and carries the
  API-02 headers with ``X-Attack-Stage: recon``. It cannot be handed an unguarded
  client. A refused URL is recorded and never sent.
* **Read-only.** Only ``GET`` is sent. Forms are recorded, never submitted.
  Redirects are not followed automatically: a ``Location`` is queued like a link,
  so it is checked like any other URL.
* **One origin.** Only links with the seed's scheme, host and port are followed.
  Other links are listed in :attr:`CrawlResult.offsite` and never requested.
* **Bounded.** ``max_pages``, ``max_depth``, ``max_body_bytes`` per response, and a
  minimum interval between requests, so the lab is never flooded (M03-04 adds the
  full rate governor). Query strings are visited once per *set of parameter names*,
  so pagination cannot keep the crawler busy.
* **No secrets kept.** Cookies are recorded by name and flags only; values are
  discarded (the ASM has no value field).
"""

from __future__ import annotations

import logging
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from red_team.models.asm import AttackSurfaceMap, EndpointSource
from red_team.recon.discovery import (
    Diagnostic,
    DiscoveredCookie,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParam,
    parse_set_cookie,
    value_type,
)
from red_team.recon.js import extract_js_endpoints
from red_team.recon.surface import SurfaceBuilder
from red_team.scope import (
    AttackStage,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
    build_scoped_client,
)

log = logging.getLogger(__name__)

#: Hidden-field names that carry an anti-CSRF token.
_CSRF_NAME_RE = re.compile(
    r"csrf|xsrf|authenticity_token|__requestverificationtoken|^_token$", re.IGNORECASE
)
_FOLLOWED_SCHEMES = ("http", "https")
#: Per-request timeout for lab targets [REC]; the STD sets none for target traffic.
REQUEST_TIMEOUT_S = 5.0


@dataclass(frozen=True, slots=True)
class CrawlLimits:
    max_pages: int = 100
    max_depth: int = 4
    max_body_bytes: int = 1_048_576
    min_interval_s: float = 0.1

    def __post_init__(self) -> None:
        if self.max_pages < 1 or self.max_depth < 0 or self.max_body_bytes < 1:
            raise ValueError("crawl limits must be positive")
        if self.min_interval_s < 0:
            raise ValueError("min_interval_s must not be negative")


@dataclass(slots=True)
class _Param:
    name: str
    location: str
    type: str


@dataclass(slots=True)
class _Endpoint:
    url: str
    method: str
    content_type: str | None = None
    auth_required: bool = False
    params: dict[tuple[str, str], _Param] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class FoundForm:
    action: str
    method: str
    fields: tuple[str, ...]
    csrf: bool


@dataclass(frozen=True, slots=True)
class FoundCookie:
    name: str
    http_only: bool
    secure: bool
    same_site: str | None


@dataclass(slots=True)
class CrawlResult:
    """What one crawl saw, before it becomes an Attack Surface Map."""

    target: str
    fetched: list[str] = field(default_factory=list)
    refused: list[tuple[str, str]] = field(default_factory=list)  # (url, reason code)
    failed: list[tuple[str, str]] = field(default_factory=list)  # (url, error type)
    offsite: list[str] = field(default_factory=list)
    endpoints: dict[tuple[str, str], _Endpoint] = field(default_factory=dict)
    forms: list[FoundForm] = field(default_factory=list)
    cookies: dict[str, FoundCookie] = field(default_factory=dict)
    #: Endpoints guessed from fetched and inline scripts (``source: "js"``), never requested.
    js_endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    js_diagnostics: list[Diagnostic] = field(default_factory=list)


# ---- HTML parsing ------------------------------------------------------------------------


@dataclass(slots=True)
class _RawForm:
    action: str
    method: str
    fields: list[str] = field(default_factory=list)
    types: dict[str, str] = field(default_factory=dict)
    csrf: bool = False


class _PageParser(HTMLParser):
    """Collects link targets and forms from one HTML page (stdlib parser, no scripts run)."""

    _LINK_ATTRS = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[_RawForm] = []
        self.scripts: list[str] = []  # inline script text
        self._form: _RawForm | None = None
        self._script: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in self._LINK_ATTRS and a.get(self._LINK_ATTRS[tag]):
            self.links.append(a[self._LINK_ATTRS[tag]].strip())
        elif tag == "script":
            if a.get("src"):
                self.links.append(a["src"].strip())  # fetched like a link, parsed as JS
            else:
                self._script = []
        elif tag == "form":
            method = a.get("method", "get").strip().upper()
            self._form = _RawForm(a.get("action", "").strip(), method)
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            name = a.get("name", "").strip()
            kind = a.get("type", "text").strip().lower() if tag == "input" else tag
            if not name or kind in ("submit", "reset", "image", "button"):
                return
            if name not in self._form.fields:
                self._form.fields.append(name)
                self._form.types[name] = "number" if kind in ("number", "range") else "string"
            if kind == "hidden" and _CSRF_NAME_RE.search(name):
                self._form.csrf = True

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "script" and self._script is not None:
            self.scripts.append("".join(self._script))
            self._script = None


def _parse_set_cookie(header: str) -> FoundCookie | None:
    """Name and flags of one ``Set-Cookie`` header; the value is dropped on purpose."""
    parsed = parse_set_cookie(header)
    return FoundCookie(*parsed) if parsed is not None else None


# ---- the crawler -------------------------------------------------------------------------


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urlsplit(url)
    default = {"http": 80, "https": 443}.get(p.scheme.lower())
    return p.scheme.lower(), (p.hostname or "").lower(), p.port or default


def _strip_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def _visit_key(url: str) -> tuple[str, tuple[str, ...]]:
    """Path plus the sorted *names* of the query parameters (values ignored)."""
    names = sorted({k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)})
    return _strip_query(url), tuple(names)


class Crawler:
    """Breadth-first, same-origin, GET-only crawler over a scope-guarded client."""

    def __init__(
        self,
        guard: ScopeGuard,
        correlation: CorrelationContext,
        *,
        inner: httpx.BaseTransport | None = None,
        limits: CrawlLimits | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if correlation.stage is not AttackStage.RECON:
            raise ValueError("the crawler runs in the recon stage (X-Attack-Stage: recon)")
        self._guard = guard
        self._correlation = correlation
        self._limits = limits or CrawlLimits()
        self._sleep = sleep
        self._client = build_scoped_client(
            guard,
            inner,
            correlation=correlation,
            follow_redirects=False,
            timeout=httpx.Timeout(REQUEST_TIMEOUT_S),
        )

    def __enter__(self) -> Crawler:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def crawl(self, seed_url: str) -> CrawlResult:
        """Crawl from ``seed_url``. Raises ``OutOfScopeError`` if the seed is refused."""
        self._guard.ensure_in_scope(seed_url)
        origin = _origin(seed_url)
        result = CrawlResult(target=seed_url)
        queue: deque[tuple[str, int]] = deque([(seed_url, 0)])
        visited: set[tuple[str, tuple[str, ...]]] = set()
        offsite: set[str] = set()

        while queue and len(result.fetched) < self._limits.max_pages:
            url, depth = queue.popleft()
            key = _visit_key(url)
            if key in visited:
                continue
            visited.add(key)
            if result.fetched or result.refused or result.failed:
                self._sleep(self._limits.min_interval_s)

            fetched = self._fetch(url, result)
            if fetched is None:
                continue
            response, body = fetched
            result.fetched.append(url)
            self._record_response(url, response, result)

            links: list[str] = []
            if response.is_redirect and response.headers.get("location"):
                links.append(response.headers["location"])
            elif response.status_code == 200 and self._is_html(response) and body is not None:
                parser = _PageParser()
                parser.feed(body.decode(response.encoding or "utf-8", errors="replace"))
                parser.close()
                links.extend(parser.links)
                self._record_forms(url, parser.forms, origin, result)
                for script in parser.scripts:
                    self._record_js(script, url, result)
            elif response.status_code == 200 and self._is_js(response) and body is not None:
                # Relative URLs in a script resolve against the document, not the script.
                self._record_js(
                    body.decode(response.encoding or "utf-8", "replace"), seed_url, result
                )

            if depth >= self._limits.max_depth:
                continue
            for link in links:
                absolute = urljoin(url, link).split("#", 1)[0]
                if urlsplit(absolute).scheme.lower() not in _FOLLOWED_SCHEMES:
                    continue  # javascript:, mailto:, data:, ...
                if _origin(absolute) != origin:
                    if absolute not in offsite:
                        offsite.add(absolute)
                        result.offsite.append(absolute)
                    continue
                if _visit_key(absolute) not in visited:
                    queue.append((absolute, depth + 1))

        log.info(
            "recon_crawl target=%s fetched=%d refused=%d failed=%d offsite=%d",
            urlsplit(seed_url).netloc,
            len(result.fetched),
            len(result.refused),
            len(result.failed),
            len(result.offsite),
        )
        return result

    # ---- internals -----------------------------------------------------------------------

    def _fetch(self, url: str, result: CrawlResult) -> tuple[httpx.Response, bytes | None] | None:
        try:
            with self._client.stream("GET", url) as response:
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self._limits.max_body_bytes:
                        # too large to parse; the endpoint is still recorded
                        return response, None
                    chunks.append(chunk)
                return response, b"".join(chunks)
        except OutOfScopeError as exc:
            result.refused.append((url, exc.decision.reason.value))
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            # InvalidURL: httpx builds ``next_request`` from a malformed Location even
            # with redirects off; the page failed, the rest of the crawl goes on.
            result.failed.append((url, type(exc).__name__))
        return None

    @staticmethod
    def _is_html(response: httpx.Response) -> bool:
        ctype = response.headers.get("content-type", "").split(";")[0].strip().lower()
        return ctype in ("text/html", "application/xhtml+xml")

    @staticmethod
    def _is_js(response: httpx.Response) -> bool:
        ctype = response.headers.get("content-type", "").split(";")[0].strip().lower()
        return ctype in ("application/javascript", "text/javascript", "application/x-javascript")

    @staticmethod
    def _record_js(script: str, base_url: str, result: CrawlResult) -> None:
        endpoints, diagnostics = extract_js_endpoints(script, base_url=base_url)
        result.js_endpoints.extend(endpoints)
        result.js_diagnostics.extend(diagnostics)

    def _record_response(self, url: str, response: httpx.Response, result: CrawlResult) -> None:
        ctype = response.headers.get("content-type", "").split(";")[0].strip().lower() or None
        endpoint = self._endpoint(result, _strip_query(url), "GET")
        endpoint.content_type = endpoint.content_type or (ctype[:256] if ctype else None)
        if response.status_code in (401, 403):
            endpoint.auth_required = True
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            endpoint.params.setdefault((name, "query"), _Param(name, "query", value_type(value)))
        for header in response.headers.get_list("set-cookie"):
            cookie = _parse_set_cookie(header)
            if cookie is not None:
                result.cookies.setdefault(cookie.name, cookie)

    def _record_forms(
        self,
        page_url: str,
        forms: list[_RawForm],
        origin: tuple[str, str, int | None],
        result: CrawlResult,
    ) -> None:
        for raw in forms:
            # HTML forms submit only GET or POST; any other value means GET.
            method = raw.method if raw.method in ("GET", "POST") else "GET"
            action = raw.action or urlsplit(page_url).path or "/"
            form = FoundForm(action[:2048], method, tuple(raw.fields), raw.csrf)
            if form not in result.forms:
                result.forms.append(form)
            target = urljoin(page_url, action)
            if urlsplit(target).scheme.lower() not in _FOLLOWED_SCHEMES:
                continue
            if _origin(target) != origin:
                if target not in result.offsite:
                    result.offsite.append(target)
                continue
            endpoint = self._endpoint(result, _strip_query(target), method)
            location = "body" if method == "POST" else "query"
            for name in raw.fields:
                param = _Param(name, location, raw.types[name])
                endpoint.params.setdefault((name, location), param)

    @staticmethod
    def _endpoint(result: CrawlResult, url: str, method: str) -> _Endpoint:
        key = (method, url)
        if key not in result.endpoints:
            result.endpoints[key] = _Endpoint(url=url, method=method)
        return result.endpoints[key]


def add_crawl_result(builder: SurfaceBuilder, result: CrawlResult) -> None:
    """Feed one crawl (its ``crawl`` endpoints, forms, cookies and ``js`` guesses) to a builder."""
    builder.use_source(EndpointSource.CRAWL)
    builder.add_endpoints(
        DiscoveredEndpoint(
            ep.method,
            ep.url,
            EndpointSource.CRAWL,
            content_type=ep.content_type,
            auth_required=ep.auth_required,
            params=tuple(DiscoveredParam(p.name, p.location, p.type) for p in ep.params.values()),
        )
        for ep in result.endpoints.values()
    )
    builder.add_forms(DiscoveredForm(f.action, f.method, f.fields, f.csrf) for f in result.forms)
    builder.add_cookies(
        DiscoveredCookie(c.name, c.http_only, c.secure, c.same_site, EndpointSource.CRAWL)
        for c in result.cookies.values()
    )
    if result.js_endpoints or result.js_diagnostics:
        builder.use_source(EndpointSource.JS)
    builder.add_endpoints(result.js_endpoints)
    builder.add_diagnostics(result.js_diagnostics)


def build_attack_surface_map(
    result: CrawlResult,
    *,
    guard: ScopeGuard,
    exercise_run_id: str,
    generated_at: datetime | None = None,
) -> AttackSurfaceMap:
    """The validated ASM of one crawl alone (``crawl`` items, plus ``js`` guesses if any).

    ``session`` stays ``None`` here; :class:`~red_team.recon.surface.SurfaceBuilder`
    with session detection is the full M02-01 path that merges every source.
    ``in_scope`` is the guard's answer for the target now: discovery never grants
    scope (plan rule 7); only the human-approved allowlist does.
    """
    builder = SurfaceBuilder()
    add_crawl_result(builder, result)
    report = builder.build(
        target=result.target,
        guard=guard,
        exercise_run_id=exercise_run_id,
        generated_at=generated_at,
        session_detection=False,
    )
    return report.asm
