"""HAR 1.2 import (M02-01, ``source: "har"``).

Reads a capture the team recorded in the lab (a local file or parsed document); no
request in it is replayed. Values are inspected only to type parameters and to
recognise session tokens by shape, then discarded: the import keeps names, types
and flags, never cookie values, tokens, passwords or bodies.

* **Endpoint per entry:** request method and URL without the query; the response
  ``content.mimeType`` as ``content_type``; ``auth_required`` on 401/403.
* **Parameters:** ``queryString`` (or the URL's query), and the request body: JSON
  object keys (JSON value types), ``application/x-www-form-urlencoded`` and
  ``multipart/form-data`` ``params`` (or the form text). Repeated names in one entry
  widen their type.
* **Cookies:** ``Set-Cookie`` response headers (name and flags).
* **Session evidence:** ``Authorization: Bearer <JWT-shaped>`` -> jwt, ``Basic`` ->
  basic, a JWT-shaped request cookie -> jwt in that cookie, a JWT-shaped string in a
  JSON response object -> jwt at ``body:<dotted.path>``.
* **Malformed input:** a document without ``log.entries`` is refused; a bad entry is
  skipped with a diagnostic.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from red_team.models.asm import EndpointSource
from red_team.recon.discovery import (
    Diagnostic,
    DiscoveredCookie,
    DiscoveredEndpoint,
    DiscoveredParam,
    ReconInputError,
    SessionEvidence,
    json_type,
    parse_set_cookie,
    strip_query,
    value_type,
    widen,
)
from red_team.recon.session import is_jwt_shaped, token_location

MAX_HAR_BYTES = 52_428_800
MAX_ENTRIES = 10_000
MAX_BODY_CHARS = 1_048_576
_SRC = EndpointSource.HAR
_JSON_DEPTH = 4


class HarImport:
    __slots__ = ("cookies", "diagnostics", "endpoints", "evidence")

    def __init__(self) -> None:
        self.endpoints: list[DiscoveredEndpoint] = []
        self.cookies: list[DiscoveredCookie] = []
        self.evidence: list[SessionEvidence] = []
        self.diagnostics: list[Diagnostic] = []

    def note(self, code: str, detail: str) -> None:
        self.diagnostics.append(Diagnostic(_SRC, code, detail[:200]))


def load_har(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) > MAX_HAR_BYTES:
        raise ReconInputError("HAR file is too large")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        # No chaining: JSONDecodeError.doc / UnicodeDecodeError.object hold the capture.
        raise ReconInputError("HAR file is not valid JSON") from None
    if not isinstance(doc, dict):
        raise ReconInputError("HAR document must be an object")
    return doc


def _headers(raw: object) -> list[tuple[str, str]]:
    if not isinstance(raw, list):
        return []
    return [
        (h["name"].lower(), h["value"])
        for h in raw
        if isinstance(h, Mapping)
        and isinstance(h.get("name"), str)
        and isinstance(h.get("value"), str)
    ]


def _add(params: dict[tuple[str, str], str], name: object, location: str, ptype: str) -> None:
    if not isinstance(name, str) or not 1 <= len(name) <= 256:
        return
    key = (name, location)
    params[key] = widen(params[key], ptype) if key in params else ptype


def _body_params(post: object, params: dict[tuple[str, str], str]) -> None:
    if not isinstance(post, Mapping):
        return
    mime = str(post.get("mimeType", "")).split(";")[0].strip().lower()
    text = post.get("text") if isinstance(post.get("text"), str) else ""
    if len(text) > MAX_BODY_CHARS:
        return
    if mime == "application/json" or mime.endswith("+json"):
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            return
        if isinstance(body, dict):
            for name, value in body.items():
                _add(params, name, "body", json_type(value))
        return
    if mime in ("application/x-www-form-urlencoded", "multipart/form-data"):
        raw = post.get("params")
        if isinstance(raw, list) and raw:
            for p in raw:
                if isinstance(p, Mapping):
                    value = p.get("value") if isinstance(p.get("value"), str) else ""
                    ptype = "string" if "fileName" in p else value_type(value)
                    _add(params, p.get("name"), "body", ptype)
        elif mime == "application/x-www-form-urlencoded":
            for name, value in parse_qsl(text, keep_blank_values=True):
                _add(params, name, "body", value_type(value))


def _jwt_paths(node: object, prefix: str = "", depth: int = 0) -> list[str]:
    """Dotted paths of JWT-shaped strings in a JSON object (bounded depth)."""
    if depth > _JSON_DEPTH or not isinstance(node, dict):
        return []
    found: list[str] = []
    for key, value in node.items():  # JSON object keys are always strings
        path = f"{prefix}.{key}" if prefix else key
        if is_jwt_shaped(value):
            found.append(path)
        elif isinstance(value, dict):
            found += _jwt_paths(value, path, depth + 1)
    return found


def _session_evidence(
    request: Mapping[str, Any], response: Mapping[str, Any], out: HarImport
) -> None:
    issuer = (request["method"], request["url"])  # a token in the response came from here
    for name, value in _headers(request.get("headers")):
        if name == "authorization":
            scheme, _, credential = value.strip().partition(" ")
            if scheme.lower() == "bearer" and is_jwt_shaped(credential):
                out.evidence.append(SessionEvidence(_SRC, "jwt", "header:Authorization"))
            elif scheme.lower() == "basic" and credential:
                out.evidence.append(SessionEvidence(_SRC, "basic", "header:Authorization"))
    cookies = request.get("cookies")
    if isinstance(cookies, list):
        for c in cookies:
            if (
                isinstance(c, Mapping)
                and isinstance(c.get("name"), str)
                and is_jwt_shaped(c.get("value"))
            ):
                out.evidence.append(
                    SessionEvidence(_SRC, "jwt", token_location("cookie", c["name"]))
                )
    content = response.get("content")
    if isinstance(content, Mapping) and content.get("encoding") is None:
        mime = str(content.get("mimeType", "")).split(";")[0].strip().lower()
        text = content.get("text")
        if mime == "application/json" and isinstance(text, str) and len(text) <= MAX_BODY_CHARS:
            try:
                body = json.loads(text)
            except json.JSONDecodeError:
                return
            for path in _jwt_paths(body):
                location = token_location("body", path)
                out.evidence.append(SessionEvidence(_SRC, "jwt", location, issuer))


def import_har(doc: Mapping[str, Any]) -> HarImport:
    log = doc.get("log")
    entries = log.get("entries") if isinstance(log, Mapping) else None
    if not isinstance(entries, list):
        raise ReconInputError("not a HAR document (missing log.entries)")
    if len(entries) > MAX_ENTRIES:
        raise ReconInputError("HAR document has too many entries")

    out = HarImport()
    for index, entry in enumerate(entries):
        request = entry.get("request") if isinstance(entry, Mapping) else None
        response = entry.get("response") if isinstance(entry, Mapping) else None
        response = response if isinstance(response, Mapping) else {}
        if (
            not isinstance(request, Mapping)
            or not isinstance(request.get("method"), str)
            or not isinstance(request.get("url"), str)
        ):
            out.note("invalid_entry", f"entry {index}: request without method/url")
            continue
        url = request["url"]
        try:
            split = urlsplit(url)
        except ValueError:
            out.note("invalid_entry", f"entry {index}: unparseable url")
            continue
        params: dict[tuple[str, str], str] = {}
        query = request.get("queryString")
        if isinstance(query, list) and query:
            for q in query:
                if isinstance(q, Mapping):
                    value = q.get("value") if isinstance(q.get("value"), str) else ""
                    _add(params, q.get("name"), "query", value_type(value))
        else:
            for name, value in parse_qsl(split.query, keep_blank_values=True):
                _add(params, name, "query", value_type(value))
        _body_params(request.get("postData"), params)

        content = response.get("content")
        mime = content.get("mimeType") if isinstance(content, Mapping) else None
        ctype = mime.split(";")[0].strip().lower()[:256] or None if isinstance(mime, str) else None
        status = response.get("status")
        out.endpoints.append(
            DiscoveredEndpoint(
                request["method"],
                strip_query(url) if split.scheme else url,
                _SRC,
                content_type=ctype,
                auth_required=status in (401, 403),
                params=tuple(DiscoveredParam(n, loc, t) for (n, loc), t in params.items()),
            )
        )
        for name, value in _headers(response.get("headers")):
            if name == "set-cookie":
                parsed = parse_set_cookie(value)
                if parsed is None:
                    continue
                out.cookies.append(DiscoveredCookie(*parsed, source=_SRC))
                if is_jwt_shaped(value.split(";", 1)[0].partition("=")[2]):
                    location = token_location("cookie", parsed[0])
                    issuer = (request["method"], url)
                    out.evidence.append(SessionEvidence(_SRC, "jwt", location, issuer))
        _session_evidence(request, response, out)
    return out
