"""Merge recon discoveries from every source into one Attack Surface Map (M02-01).

Inputs are :class:`DiscoveredEndpoint` lists from the crawler (``crawl``), JavaScript
extraction (``js``), OpenAPI import (``openapi``) and HAR import (``har``). Output is
a :class:`SurfaceReport`: the validated shared ASM plus Red-internal provenance.

Merge rules (deterministic: the same inputs always give the same map):

* **Key.** One endpoint per ``(method, URL)``; the URL is compared without query or
  fragment, with lower-case scheme and host, without a default port, and with
  path-template names ignored (``/basket/{id}`` = ``/basket/{basketId}``).
* **Concrete into template.** A concrete URL (``/api/items/5``) that matches a
  template of the same method (``/api/items/{id}``) is merged into it; the most
  specific template (most literal segments, then URL order) wins. A path the OpenAPI
  document declares literally (``/api/items/search``) is never folded into a
  template, and templates are never invented from concrete URLs.
* **Source.** The shared contract allows one ``source`` per endpoint, so the map
  carries the most authoritative contributor, by :data:`SOURCE_PRECEDENCE`:
  ``openapi`` (declared) > ``har`` (observed traffic) > ``crawl`` (fetched) > ``js``
  (static guess). *Every* contributing source, and every concrete URL merged into a
  template, is kept in :attr:`SurfaceReport.provenance`, so nothing is lost.
* **Parameters.** Union by ``(name, location)``. Within one source, differing types
  widen (``integer`` + ``number`` = ``number``, anything else = ``string``). Across
  sources the most authoritative source's type wins and the disagreement is recorded
  in :attr:`SurfaceReport.conflicts`. Order: the most authoritative source first,
  then first-seen order.
* **Other fields.** ``content_type`` from the most authoritative source that has one;
  ``auth_required`` is true if any source says so (the safe reading for planning).
* **Scope.** Only endpoints on the target's origin enter the map; the rest are listed
  in :attr:`SurfaceReport.excluded` (plan rule 7: discovery never grants scope). The
  target itself must pass the scope guard.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from red_team.models.asm import AttackSurfaceMap, EndpointSource, ParamLocation, ParamType
from red_team.recon.discovery import (
    METHOD_ORDER,
    SCHEMA_SOURCE_ORDER,
    SOURCE_PRECEDENCE,
    SOURCE_RANK,
    TEMPLATE_SEGMENT_RE,
    UUID_RE,
    Diagnostic,
    DiscoveredCookie,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParam,
    SessionEvidence,
    normalize_method,
    origin_of,
    strip_query,
    template_names,
    valid_endpoint_url,
    value_type,
    widen,
)
from red_team.recon.session import JWT_RE, SessionAnalysis, analyse_session, cookie_evidence
from red_team.scope import ScopeGuard

_METHOD_TOKEN_RE = re.compile(r"[A-Za-z]{1,20}")
#: A path segment of 32+ hex digits (reset/session tokens, API keys); UUIDs have dashes.
_HEX_SECRET_RE = re.compile(r"[0-9a-fA-F]{32,}")


@dataclass(frozen=True, slots=True)
class EndpointProvenance:
    endpoint_id: str
    sources: tuple[EndpointSource, ...]  # most authoritative first
    merged_urls: tuple[str, ...]  # concrete URLs folded into this template
    inferred_method: bool  # every contributor was a JS guess


@dataclass(frozen=True, slots=True)
class ParamConflict:
    endpoint_id: str
    name: str
    location: str
    chosen: str
    seen: tuple[tuple[EndpointSource, str], ...]


@dataclass(frozen=True, slots=True)
class SurfaceReport:
    asm: AttackSurfaceMap
    provenance: tuple[EndpointProvenance, ...]
    conflicts: tuple[ParamConflict, ...]
    excluded: tuple[tuple[str, str, str], ...]  # (method, url, reason)
    diagnostics: tuple[Diagnostic, ...]
    #: Every auth mechanism and login candidate seen, and any ambiguity (see session.py).
    session_analysis: SessionAnalysis


# ---- merge --------------------------------------------------------------------------------


def _canonical(url: str) -> tuple[str, str, int | None, tuple[str, ...]]:
    scheme, host, port = origin_of(url)
    segs = urlsplit(url).path.split("/") if urlsplit(url).path else ["", ""]
    return scheme, host, port, tuple("{}" if TEMPLATE_SEGMENT_RE.match(s) else s for s in segs)


def _is_template(key: tuple[str, str, int | None, tuple[str, ...]]) -> bool:
    return "{}" in key[3]


@dataclass(slots=True)
class _Merged:
    method: str
    url: str  # display URL: from the most authoritative contributor
    key: tuple[str, str, int | None, tuple[str, ...]]
    contributions: list[DiscoveredEndpoint] = field(default_factory=list)
    merged_urls: list[str] = field(default_factory=list)
    path_values: list[tuple[EndpointSource, int, str]] = field(default_factory=list)


def _best_template(
    concrete: tuple[str, str, int | None, tuple[str, ...]],
    method: str,
    templates: Sequence[_Merged],
) -> _Merged | None:
    best: tuple[int, str] | None = None
    chosen = None
    for t in templates:
        if t.method != method or t.key[:3] != concrete[:3] or len(t.key[3]) != len(concrete[3]):
            continue
        if all(ts in ("{}", cs) for ts, cs in zip(t.key[3], concrete[3], strict=True)):
            literal = sum(1 for ts in t.key[3] if ts != "{}")
            rank = (-literal, t.url)
            if best is None or rank < best:
                best, chosen = rank, t
    return chosen


def _check_param(p: DiscoveredParam) -> bool:
    return (
        isinstance(p.name, str)
        and 1 <= len(p.name) <= 256
        and p.location in ParamLocation._value2member_map_
        and p.type in ParamType._value2member_map_
    )


class SurfaceBuilder:
    """Collects discoveries from any source, then builds one validated map."""

    def __init__(self) -> None:
        self._endpoints: list[DiscoveredEndpoint] = []
        self._cookies: list[DiscoveredCookie] = []
        self._forms: list[DiscoveredForm] = []
        self._evidence: list[SessionEvidence] = []
        self._diagnostics: list[Diagnostic] = []
        self._sources: set[EndpointSource] = set()

    def use_source(self, source: EndpointSource) -> None:
        """Mark a source as analysed (it is listed in ``sources_used`` even if it found nothing)."""
        self._sources.add(source)

    def add_endpoints(self, endpoints: Iterable[DiscoveredEndpoint]) -> None:
        for ep in endpoints:
            self._sources.add(ep.source)
            method = normalize_method(ep.method)
            if method is None:
                # Name the method only if it is a plain token: the field is input data.
                shown = ep.method if isinstance(ep.method, str) else ""
                shown = shown if _METHOD_TOKEN_RE.fullmatch(shown) else "<not a method token>"
                self._diagnostics.append(Diagnostic(ep.source, "unsupported_method", shown))
                continue
            if not valid_endpoint_url(ep.url):
                self._diagnostics.append(
                    Diagnostic(ep.source, "invalid_url", "not an absolute http(s) URL")
                )
                continue
            params = tuple(p for p in ep.params if _check_param(p))
            if len(params) != len(ep.params):
                self._diagnostics.append(
                    Diagnostic(ep.source, "invalid_param", "parameter dropped (name/location/type)")
                )
            ctype = ep.content_type[:256] if ep.content_type else None
            url = self._sanitize_url(ep.url, ep.source)
            self._endpoints.append(
                DiscoveredEndpoint(
                    method,
                    url,
                    ep.source,
                    ctype,
                    ep.auth_required,
                    params,
                    ep.inferred_method,
                )
            )

    def _sanitize_url(self, url: str, source: EndpointSource, report: bool = True) -> str:
        """No query, fragment or userinfo; token-shaped path segments become ``{token}``."""
        p = urlsplit(strip_query(url))
        netloc = p.netloc
        if "@" in netloc:
            netloc = netloc.rpartition("@")[2]
            if report:
                self._diagnostics.append(
                    Diagnostic(source, "credentials_in_url", "userinfo removed")
                )
        segments = p.path.split("/")
        redacted = [
            "{token}" if JWT_RE.fullmatch(seg) or _HEX_SECRET_RE.fullmatch(seg) else seg
            for seg in segments
        ]
        if redacted != segments and report:
            self._diagnostics.append(
                Diagnostic(source, "token_in_path", "path segment replaced by {token}")
            )
        return urlunsplit((p.scheme, netloc, "/".join(redacted), "", ""))

    def add_cookies(self, cookies: Iterable[DiscoveredCookie]) -> None:
        self._cookies.extend(cookies)

    def add_forms(self, forms: Iterable[DiscoveredForm]) -> None:
        for f in forms:
            if f not in self._forms:
                self._forms.append(f)

    def add_session_evidence(self, evidence: Iterable[SessionEvidence]) -> None:
        self._evidence.extend(evidence)

    def add_diagnostics(self, diagnostics: Iterable[Diagnostic]) -> None:
        self._diagnostics.extend(diagnostics)

    # ---- build ------------------------------------------------------------------------

    def build(
        self,
        *,
        target: str,
        guard: ScopeGuard,
        exercise_run_id: str,
        generated_at: datetime | None = None,
        session_detection: bool = True,
    ) -> SurfaceReport:
        guard.ensure_in_scope(target)  # discovery never grants scope
        origin = origin_of(target)
        excluded: list[tuple[str, str, str]] = []
        in_origin: list[DiscoveredEndpoint] = []
        for ep in self._endpoints:
            if origin_of(ep.url) != origin:
                excluded.append((ep.method, ep.url, "offsite"))
            else:
                in_origin.append(ep)

        # Most authoritative first, so display URLs and first-seen orders follow precedence.
        ordered = sorted(enumerate(in_origin), key=lambda ie: (SOURCE_RANK[ie[1].source], ie[0]))
        groups: dict[tuple[str, tuple[str, str, int | None, tuple[str, ...]]], _Merged] = {}
        concretes: list[DiscoveredEndpoint] = []
        for _, ep in ordered:
            key = _canonical(ep.url)
            if not _is_template(key):
                concretes.append(ep)
                continue
            group = groups.setdefault((ep.method, key), _Merged(ep.method, ep.url, key))
            group.contributions.append(ep)

        templates = list(groups.values())
        # Literal paths an OpenAPI document declares are endpoints in their own right.
        for ep in concretes:
            if ep.source is EndpointSource.OPENAPI:
                key = (ep.method, _canonical(ep.url))
                groups.setdefault(key, _Merged(ep.method, ep.url, key[1])).contributions.append(ep)
        for ep in concretes:
            if ep.source is EndpointSource.OPENAPI:
                continue
            key = _canonical(ep.url)
            if (ep.method, key) in groups:
                group = groups[(ep.method, key)]
            else:
                tmpl = _best_template(key, ep.method, templates)
                if tmpl is not None:
                    tmpl.merged_urls.append(ep.url)
                    for i, (ts, cs) in enumerate(zip(tmpl.key[3], key[3], strict=True)):
                        if ts == "{}":
                            tmpl.path_values.append((ep.source, i, cs))
                    tmpl.contributions.append(ep)
                    continue
                group = groups.setdefault((ep.method, key), _Merged(ep.method, ep.url, key))
            group.contributions.append(ep)

        merged = sorted(groups.values(), key=lambda g: (strip_query(g.url), METHOD_ORDER[g.method]))
        endpoints: list[dict[str, object]] = []
        provenance: list[EndpointProvenance] = []
        conflicts: list[ParamConflict] = []
        for i, group in enumerate(merged, start=1):
            ep_id = f"ep-{i:03d}"
            endpoint, conf = self._merge_group(ep_id, group)
            endpoints.append(endpoint)
            conflicts.extend(conf)
            sources = tuple(
                sorted({c.source for c in group.contributions}, key=SOURCE_RANK.__getitem__)
            )
            provenance.append(
                EndpointProvenance(
                    ep_id,
                    sources,
                    tuple(dict.fromkeys(group.merged_urls)),
                    all(c.inferred_method for c in group.contributions),
                )
            )

        analysis = SessionAnalysis(None, (), (), ())
        if session_detection:
            ids: dict[tuple[str, tuple[str, str, int | None, tuple[str, ...]]], str] = {}
            for p, group in zip(provenance, merged, strict=True):
                for c in group.contributions:
                    ids.setdefault((group.method, _canonical(c.url)), p.endpoint_id)

            def lookup(method: str, url: str) -> str | None:
                if not valid_endpoint_url(url):
                    return None
                return ids.get(
                    (
                        method.upper(),
                        _canonical(self._sanitize_url(url, EndpointSource.HAR, report=False)),
                    )
                )

            evidence = [*self._evidence, *cookie_evidence(self._cookies)]
            analysis = analyse_session(endpoints, evidence, lookup)
        session = analysis.session

        cookies: dict[str, DiscoveredCookie] = {}
        for c in sorted(self._cookies, key=lambda c: SOURCE_RANK[c.source]):
            cookies.setdefault(c.name, c)

        when = (generated_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
        sources_used = sorted(self._sources, key=SCHEMA_SOURCE_ORDER.__getitem__)
        asm = AttackSurfaceMap.model_validate(
            {
                "asm_version": "1.0",
                "exercise_run_id": exercise_run_id,
                "target": target,
                "in_scope": guard.is_in_scope(target),
                "generated_at": when.isoformat().replace("+00:00", "Z"),
                "endpoints": endpoints,
                "forms": [
                    {
                        "id": f"form-{i:03d}",
                        "action": f.action,
                        "method": f.method,
                        "fields": list(f.fields),
                        "csrf": f.csrf,
                    }
                    for i, f in enumerate(self._forms, start=1)
                ],
                "cookies": [
                    {
                        "name": c.name,
                        "http_only": c.http_only,
                        "secure": c.secure,
                        "same_site": c.same_site,
                    }
                    for c in cookies.values()
                ],
                "session": session,
                "sources_used": [s.value for s in sources_used],
            }
        )
        return SurfaceReport(
            asm,
            tuple(provenance),
            tuple(conflicts),
            tuple(excluded),
            tuple(self._diagnostics),
            analysis,
        )

    @staticmethod
    def _merge_group(ep_id: str, group: _Merged) -> tuple[dict[str, object], list[ParamConflict]]:
        contribs = sorted(group.contributions, key=lambda c: SOURCE_RANK[c.source])  # stable
        top = contribs[0]
        # Per source: (name, location) -> widened type, in first-seen order.
        per_source: dict[EndpointSource, dict[tuple[str, str], str]] = {}
        order: list[tuple[str, str]] = []
        for c in contribs:
            seen = per_source.setdefault(c.source, {})
            for p in c.params:
                k = (p.name, p.location)
                seen[k] = widen(seen[k], p.type) if k in seen else p.type
                if k not in order:
                    order.append(k)
        names = template_names(group.url)
        for source, index, value in group.path_values:
            # Template variable at segment ``index``: type observed from the concrete URL.
            var_pos = [i for i, s in enumerate(group.key[3]) if s == "{}"].index(index)
            k = (names[var_pos], "path")
            seen = per_source.setdefault(source, {})
            vtype = value_type(value) if not UUID_RE.fullmatch(value) else "string"
            seen[k] = widen(seen[k], vtype) if k in seen else vtype
            if k not in order:
                order.append(k)
        for name in names:  # every template variable is a path parameter
            k = (name, "path")
            if k not in order:
                order.append(k)
                per_source.setdefault(top.source, {})[k] = "string"

        params: list[dict[str, str]] = []
        conflicts: list[ParamConflict] = []
        for name, location in order:
            by_source = [
                (s, per_source[s][(name, location)])
                for s in SOURCE_PRECEDENCE
                if s in per_source and (name, location) in per_source[s]
            ]
            chosen = by_source[0][1]
            if len({t for _, t in by_source}) > 1:
                conflicts.append(ParamConflict(ep_id, name, location, chosen, tuple(by_source)))
            params.append({"name": name, "location": location, "type": chosen})

        content_type = next((c.content_type for c in contribs if c.content_type), None)
        endpoint = {
            "id": ep_id,
            "url": group.url,
            "method": group.method,
            "source": top.source.value,
            "content_type": content_type,
            "auth_required": any(c.auth_required for c in contribs),
            "params": params,
        }
        return endpoint, conflicts
