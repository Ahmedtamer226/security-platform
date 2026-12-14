"""Static JavaScript endpoint extraction (M02-01, ``source: "js"``).

Reads script *text* with regular expressions; nothing is executed, evaluated or
fetched here (the crawler fetches same-origin scripts through the scope guard and
passes their text in). Found URLs are recorded, never requested: they are guesses.

What is recognised:

* ``fetch(URL, { method: "POST" })``; without a visible method, GET is assumed and
  the endpoint is marked ``inferred_method``.
* ``<client>.get|post|put|patch|delete|head|options(URL`` when the receiver's name
  marks an HTTP client: a word of it is ``http``, ``api``, ``client``, ``axios``,
  ``rest``, ``request``, ``ajax``, ``ky``, ``got``, ``superagent`` or ``fetcher``, or it
  is ``$``/``jQuery`` (``this.http.get``, ``axios.post``, ``$.get``, ``apiClient.put``).
  ``cache.get('/x')`` or ``seen.delete('/x')`` on a Map or Set is not a request.
* ``xhr.open("METHOD", URL`` with an upper-case method token or a known verb; other
  upper-case tokens (``PROPFIND``) are kept so the merge step reports them.
* Bare string literals that look like API paths (``/api/<x>...``, ``/rest/<x>...``,
  ``/v1/<x>...``, ``/graphql``): GET, ``inferred_method``. A bare prefix such as
  ``'/api'`` is a base path, not an endpoint, and is ignored.

URL forms: quoted literals; template literals, where ``${expr}`` becomes a path
template ``{expr}`` (simple identifiers only, else ``{param}``); a literal ending in
``/`` followed by ``+ identifier`` becomes ``/literal/{identifier}``; and
``base + '/path'`` in a call keeps ``/path``. Query strings give query parameters.
Relative URLs resolve against ``base_url`` (the document).

False-positive guards: matches inside ``//`` and ``/* */`` comments are ignored (a
small scanner tracks strings, template literals and regular-expression literals); a
URL whose concatenation continues with anything but one identifier (``'/a/' + 5``,
``'/a/' + id + '/b'``) is incomplete and dropped rather than recorded truncated.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import replace
from urllib.parse import parse_qsl, urljoin, urlsplit

from red_team.models.asm import EndpointSource
from red_team.recon.discovery import (
    Diagnostic,
    DiscoveredEndpoint,
    DiscoveredParam,
    strip_query,
    value_type,
)

MAX_SCRIPT_BYTES = 2_097_152
_STR = r"""(?P<q>["'`])(?P<url>(?:(?!(?P=q))[^\\\n]|\\.){1,2048})(?P=q)"""
_CONCAT = r"(?:\s*\+\s*(?P<ident>[A-Za-z_$][\w$]{0,63}(?:\.[A-Za-z_$][\w$]{0,63}){0,3}))?"
#: ``base + `` before the URL literal of a call (``this.host + '/api/x'``).
_PREFIX = r"(?:[A-Za-z_$][\w$]{0,63}(?:\.[A-Za-z_$][\w$]{0,63}){0,3}\s*\+\s*)?"
_FETCH_RE = re.compile(r"\bfetch\s*\(\s*" + _PREFIX + _STR + _CONCAT)
_SHORT_RE = re.compile(
    r"(?P<recv>[A-Za-z_$][\w$]{0,63})\s*\.\s*(?P<m>get|post|put|patch|delete|head|options)"
    r"\s*(?:<[^>()]{0,200}>)?\s*\(\s*" + _PREFIX + _STR + _CONCAT
)
_XHR_RE = re.compile(
    r"\.open\s*\(\s*[\"'](?P<m>[A-Z]{3,20}|get|post|put|patch|delete|head|options)[\"']"
    r"\s*,\s*" + _PREFIX + _STR + _CONCAT
)
_CLIENT_WORDS = frozenset(
    {"http", "https", "api", "client", "axios", "rest", "request", "requests", "ajax", "ky",
     "got", "superagent", "fetcher"}
)  # fmt: skip
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_MORE_CONCAT_RE = re.compile(r"\s*\+")
_BARE_RE = re.compile(
    r"""(?P<q>["'`])(?P<url>/(?:(?:api|rest|v\d{1,2})/[^"'`\s\\/?]|graphql(?![^"'`/?]))"""
    r"""[^"'`\s\\]{0,2040})(?P=q)""" + _CONCAT
)
_METHOD_OPT_RE = re.compile(r"""\bmethod\s*:\s*["'`](?P<m>[A-Za-z]{1,20})["'`]""")
_TEMPLATE_EXPR_RE = re.compile(r"\$\{([^{}]{0,200})\}")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]{0,63}")
_URLISH_RE = re.compile(r"^(?:https?://|/|\./|\.\./)")


def _is_http_client(name: str) -> bool:
    if name in ("$", "jQuery", "jquery"):
        return True
    return any(w.lower() in _CLIENT_WORDS for w in _WORD_RE.findall(name.replace("$", "_")))


def _comment_spans(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` of every comment, skipping strings, templates and regex literals.

    A heuristic scanner (no full JavaScript parser): a ``/`` starts a regex literal when
    the previous significant character cannot end an expression.
    """
    spans: list[tuple[int, int]] = []
    i, n, prev = 0, len(text), ""
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c in "'\"`":
            i += 1
            while i < n and text[i] != c and (c == "`" or text[i] != "\n"):
                i += 2 if text[i] == "\\" else 1
            i, prev = i + 1, c
        elif c == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            spans.append((i, end))
            i = end
        elif c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            spans.append((i, end))
            i = end
        elif c == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^"):
            i, in_class = i + 1, False
            while i < n and text[i] != "\n":
                ch = text[i]
                if ch == "\\":
                    i += 2
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                i += 1
            i, prev = i + 1, "/"
        else:
            if not c.isspace():
                prev = c
            i += 1
    return spans


def _param_name(expr: str) -> str:
    """Last identifier of ``a.b.c`` (``c``), else ``param``."""
    last = expr.strip().split(".")[-1]
    return last if _IDENT_RE.fullmatch(last) else "param"


def _to_url(raw: str, quote: str, ident: str | None) -> str | None:
    if quote == "`":
        raw = _TEMPLATE_EXPR_RE.sub(lambda m: "{" + _param_name(m.group(1)) + "}", raw)
        if "${" in raw:
            return None
    if "\\" in raw or any(c.isspace() for c in raw) or not _URLISH_RE.match(raw):
        return None
    if ident is not None and raw.endswith("/") and "?" not in raw:
        raw += "{" + _param_name(ident) + "}"
    return raw


def _options_after(text: str, pos: int) -> str:
    """The rest of the call's argument list, up to its closing parenthesis (bounded)."""
    depth, end = 0, min(len(text), pos + 600)
    for i in range(pos, end):
        ch = text[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            if depth == 0:
                return text[pos:i]
            depth -= 1
    return text[pos:end]


def extract_js_endpoints(
    script: str, *, base_url: str
) -> tuple[list[DiscoveredEndpoint], list[Diagnostic]]:
    """Endpoints in one script, in order of first appearance, plus diagnostics."""
    diagnostics: list[Diagnostic] = []
    if len(script.encode("utf-8", errors="replace")) > MAX_SCRIPT_BYTES:
        diagnostics.append(Diagnostic(EndpointSource.JS, "too_large", "script not analysed"))
        return [], diagnostics

    spans = _comment_spans(script)
    starts = [a for a, _ in spans]

    def commented(pos: int) -> bool:
        i = bisect.bisect_right(starts, pos) - 1
        return i >= 0 and spans[i][0] <= pos < spans[i][1]

    def url_of(m: re.Match[str]) -> str | None:
        if commented(m.start()) or _MORE_CONCAT_RE.match(script, m.end()):
            return None  # dead code, or a URL built further than we can follow
        return _to_url(m.group("url"), m.group("q"), m.group("ident"))

    found: list[tuple[int, str, str, bool]] = []  # (pos, method, raw url, inferred)
    claimed: set[int] = set()  # start offsets of string literals already used by a call
    for m in _FETCH_RE.finditer(script):
        claimed.add(m.start("q"))
        url = url_of(m)
        if url is None:
            continue
        opt = _METHOD_OPT_RE.search(_options_after(script, m.end()))
        method, inferred = (opt.group("m"), False) if opt else ("GET", True)
        found.append((m.start(), method, url, inferred))
    for m in _SHORT_RE.finditer(script):
        if not _is_http_client(m.group("recv")):
            continue  # Map/Set/Headers method; the literal may still be a bare API path
        claimed.add(m.start("q"))
        url = url_of(m)
        if url is not None:
            found.append((m.start(), m.group("m"), url, False))
    for m in _XHR_RE.finditer(script):
        claimed.add(m.start("q"))
        url = url_of(m)
        if url is not None:
            found.append((m.start(), m.group("m"), url, False))
    for m in _BARE_RE.finditer(script):
        if m.start("q") not in claimed:
            url = url_of(m)
            if url is not None:
                found.append((m.start(), "GET", url, True))

    # One entry per (method, URL, params); it is "inferred" only if every sighting was.
    endpoints: list[DiscoveredEndpoint] = []
    seen: dict[tuple[str, str, tuple[DiscoveredParam, ...]], int] = {}
    for _, method, raw, inferred in sorted(found, key=lambda f: f[0]):
        absolute = urljoin(base_url, raw)
        query = urlsplit(absolute).query
        params = tuple(
            # A templated value ("${id}") has no observable type.
            DiscoveredParam(name, "query", "string" if "{" in value else value_type(value))
            for name, value in parse_qsl(query, keep_blank_values=True)
            if name
        )
        url = strip_query(absolute)
        key = (method.upper(), url, params)
        if key in seen:
            if not inferred:
                i = seen[key]
                endpoints[i] = replace(endpoints[i], inferred_method=False)
            continue
        seen[key] = len(endpoints)
        endpoints.append(
            DiscoveredEndpoint(
                method.upper(),
                url,
                EndpointSource.JS,
                params=params,
                inferred_method=inferred,
            )
        )
    return endpoints, diagnostics
