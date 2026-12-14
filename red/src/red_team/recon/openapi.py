"""OpenAPI 3.x import (M02-01, ``source: "openapi"``).

Reads a specification the team already holds (a local file or a parsed document);
nothing is fetched here. Swagger 2.0 is refused rather than half-read.

* **Base URL.** The first usable ``servers[]`` entry, resolved against the target, with
  ``{variables}`` replaced by their defaults; no servers means the target root. An
  absolute server on another origin is kept as-is, so the merge step excludes it as
  off-site (a spec never extends scope).
* **Operations.** ``get put post delete options head patch`` become endpoints;
  ``trace`` and unknown keys are reported as ``unsupported_method``.
* **Parameters.** Path-level then operation-level; an operation parameter replaces a
  path-level one with the same ``(name, in)``. A second definition at the same level
  is reported (``duplicate_parameter``) and the first is kept. Types come from
  ``schema.type`` (3.1 type lists: first non-``null``); local ``$ref``s are resolved
  (bounded depth, cycles refused); an unknown type becomes ``string``.
* **Request body.** Properties of the first object schema among JSON, form and
  multipart content become ``body`` parameters.
* **Content type.** First content type of the first 2xx response (what the endpoint
  serves, as for crawl and HAR).
* **auth_required.** The operation's ``security`` (else the top-level one) has a
  requirement and no empty ``{}`` alternative.
* **Session evidence.** HTTP ``bearer`` (JWT), HTTP ``basic``, or ``apiKey`` in a
  cookie, among the schemes actually required.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import yaml

from red_team.models.asm import EndpointSource
from red_team.recon.discovery import (
    METHOD_ORDER,
    Diagnostic,
    DiscoveredEndpoint,
    DiscoveredParam,
    ReconInputError,
    SessionEvidence,
)
from red_team.recon.session import token_location

MAX_SPEC_BYTES = 5_242_880
MAX_OPERATIONS = 5000
_REF_DEPTH = 16
_SRC = EndpointSource.OPENAPI
_OPERATION_KEYS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_PATH_ITEM_KEYS = {"summary", "description", "servers", "parameters", "$ref"}
_PARAM_IN = {"query", "path", "header", "cookie"}
_TYPES = {"string", "integer", "number", "boolean", "object", "array"}
_SERVER_VAR_RE = re.compile(r"\{([^{}]{1,256})\}")
_BODY_TYPES = ("application/json", "application/x-www-form-urlencoded", "multipart/form-data")


class OpenApiImport:
    """Result of one import: endpoints, session evidence and diagnostics."""

    __slots__ = ("diagnostics", "endpoints", "evidence")

    def __init__(self) -> None:
        self.endpoints: list[DiscoveredEndpoint] = []
        self.evidence: list[SessionEvidence] = []
        self.diagnostics: list[Diagnostic] = []

    def note(self, code: str, detail: str) -> None:
        self.diagnostics.append(Diagnostic(_SRC, code, detail[:200]))


def load_openapi(path: Path) -> dict[str, Any]:
    """Parse a local JSON or YAML specification (size-capped, safe YAML only)."""
    data = path.read_bytes()
    if len(data) > MAX_SPEC_BYTES:
        raise ReconInputError("OpenAPI document is too large")
    return parse_openapi_text(data.decode("utf-8"))


def parse_openapi_text(text: str) -> dict[str, Any]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            # No exception chaining: YAML errors quote the offending line of the document.
            raise ReconInputError("OpenAPI document is neither JSON nor YAML") from None
    if not isinstance(doc, dict):
        raise ReconInputError("OpenAPI document must be an object")
    return doc


class _Resolver:
    def __init__(self, doc: Mapping[str, Any]) -> None:
        self._doc = doc

    def resolve(self, node: object) -> object:
        """Follow local ``$ref``s; raises ``ReconInputError`` on a bad or cyclic ref."""
        seen: set[str] = set()
        for _ in range(_REF_DEPTH):
            if not (isinstance(node, Mapping) and isinstance(node.get("$ref"), str)):
                return node
            ref = node["$ref"]
            if not ref.startswith("#/") or ref in seen:
                raise ReconInputError("unsupported or cyclic $ref")
            seen.add(ref)
            target: object = self._doc
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, list) and part.isdigit() and int(part) < len(target):
                    target = target[int(part)]
                elif isinstance(target, Mapping) and part in target:
                    target = target[part]
                else:
                    raise ReconInputError("unresolvable $ref")
            node = target
        raise ReconInputError("$ref chain too deep")


def _schema_type(schema: object, resolver: _Resolver) -> str:
    schema = resolver.resolve(schema)
    if not isinstance(schema, Mapping):
        return "string"
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None)
    if t in _TYPES:
        return str(t)
    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return "string"


def _base_url(doc: Mapping[str, Any], target: str, out: OpenApiImport) -> str:
    servers = doc.get("servers")
    if not isinstance(servers, list) or not servers:
        return urljoin(target, "/")
    for server in servers:
        if not isinstance(server, Mapping) or not isinstance(server.get("url"), str):
            out.note("invalid_server", "server entry without a url")
            continue
        url = _expand_server_url(server, out)
        if url is not None:
            return urljoin(target, url)
    return urljoin(target, "/")


def _expand_server_url(server: Mapping[str, Any], out: OpenApiImport) -> str | None:
    """Server URL with its variables replaced in one pass (a default is never re-expanded)."""
    raw = server["url"]
    variables = server.get("variables", {})
    if not isinstance(variables, Mapping):
        out.note("invalid_server", "server variables is not an object")
        return None
    problems: list[str] = []

    def substitute(m: re.Match[str]) -> str:
        var = variables.get(m.group(1))
        default = var.get("default") if isinstance(var, Mapping) else None
        if not isinstance(default, str):
            problems.append("server variable without a string default")
            return ""
        if "{" in default or "}" in default:  # would become a path template downstream
            problems.append("server variable default contains braces")
            return ""
        enum = var.get("enum")
        if isinstance(enum, list) and enum and default not in enum:
            problems.append("server variable default is not in its enum")
            return ""
        return default

    leftover = _SERVER_VAR_RE.sub("", raw)
    if "{" in leftover or "}" in leftover:
        out.note("invalid_server", "unbalanced braces in server url")
        return None
    url = _SERVER_VAR_RE.sub(substitute, raw)
    if problems:
        out.note("invalid_server", problems[0])
        return None
    if "?" in url or "#" in url:
        out.note("invalid_server", "server url must not have a query or fragment")
        return None
    return url


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def _params(
    raw: object, level: str, resolver: _Resolver, out: OpenApiImport
) -> dict[tuple[str, str], str]:
    params: dict[tuple[str, str], str] = {}
    if raw is None:
        return params
    if not isinstance(raw, list):
        out.note("invalid_parameters", f"{level} parameters is not a list")
        return params
    for item in raw:
        try:
            p = resolver.resolve(item)
        except ReconInputError as exc:
            out.note("invalid_parameter", str(exc))
            continue
        if (
            not isinstance(p, Mapping)
            or not isinstance(p.get("name"), str)
            or not 1 <= len(p["name"]) <= 256
            or p.get("in") not in _PARAM_IN
        ):
            out.note("invalid_parameter", f"{level} parameter without a usable name/in")
            continue
        key = (p["name"], str(p["in"]))
        if key in params:
            out.note("duplicate_parameter", f"{level} parameter {key[0]!r} ({key[1]}) repeated")
            continue
        try:
            params[key] = _schema_type(p.get("schema"), resolver)
        except ReconInputError as exc:
            out.note("invalid_parameter", str(exc))
            params[key] = "string"
    return params


def _body_params(
    op: Mapping[str, Any], resolver: _Resolver, out: OpenApiImport
) -> list[tuple[str, str]]:
    try:
        body = resolver.resolve(op.get("requestBody"))
        if not isinstance(body, Mapping) or not isinstance(body.get("content"), Mapping):
            return []
        content = body["content"]
        for ctype in _BODY_TYPES:
            media = content.get(ctype)
            if not isinstance(media, Mapping):
                continue
            schema = resolver.resolve(media.get("schema"))
            if isinstance(schema, Mapping) and isinstance(schema.get("properties"), Mapping):
                return [
                    (name, _schema_type(prop, resolver))
                    for name, prop in schema["properties"].items()
                    if isinstance(name, str) and 1 <= len(name) <= 256
                ]
    except ReconInputError as exc:
        out.note("invalid_request_body", str(exc))
    return []


def _response_type(op: Mapping[str, Any]) -> str | None:
    responses = op.get("responses")
    if not isinstance(responses, Mapping):
        return None
    for code in sorted(str(c) for c in responses):
        if code.startswith("2") or code.upper() == "2XX":
            resp = responses.get(code, responses.get(int(code)) if code.isdigit() else None)
            content = resp.get("content") if isinstance(resp, Mapping) else None
            if isinstance(content, Mapping):
                for ctype in content:
                    if isinstance(ctype, str) and ctype:
                        return ctype[:256]
    return None


def _requirements(security: object) -> tuple[bool, list[str]]:
    """(auth required, scheme names required) of one ``security`` list."""
    if not isinstance(security, list) or not security:
        return False, []
    reqs = [r for r in security if isinstance(r, Mapping)]
    if any(len(r) == 0 for r in reqs):  # {} = anonymous access allowed
        return False, []
    return bool(reqs), [str(name) for r in reqs for name in r]


def _scheme_evidence(scheme: object, name: str) -> SessionEvidence | None:
    if not isinstance(scheme, Mapping):
        return None
    kind = str(scheme.get("type", "")).lower()
    if kind == "http":
        http_scheme = str(scheme.get("scheme", "")).lower()
        if http_scheme == "bearer":
            # Bearer without a JWT format is still a bearer token in the header.
            return SessionEvidence(_SRC, "jwt", "header:Authorization")
        if http_scheme == "basic":
            return SessionEvidence(_SRC, "basic", "header:Authorization")
    if kind == "apikey" and scheme.get("in") == "cookie" and isinstance(scheme.get("name"), str):
        return SessionEvidence(_SRC, "cookie", token_location("cookie", scheme["name"]))
    return None


def import_openapi(doc: Mapping[str, Any], *, target: str) -> OpenApiImport:
    """Endpoints of an OpenAPI 3.x document. Raises ``ReconInputError`` if unusable."""
    version = doc.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        if "swagger" in doc:
            raise ReconInputError("Swagger 2.0 is not supported; convert to OpenAPI 3")
        raise ReconInputError("not an OpenAPI 3.x document (missing 'openapi: 3.x')")
    paths = doc.get("paths")
    if not isinstance(paths, Mapping):
        raise ReconInputError("OpenAPI document has no 'paths' object")

    out = OpenApiImport()
    resolver = _Resolver(doc)
    base = _base_url(doc, target, out)
    top_security = doc.get("security")
    components = doc.get("components") if isinstance(doc.get("components"), Mapping) else {}
    schemes = components.get("securitySchemes")
    schemes = schemes if isinstance(schemes, Mapping) else {}
    required_schemes: list[str] = []
    count = 0

    for path, item in paths.items():
        if not isinstance(path, str) or not path.startswith("/"):
            out.note("invalid_path", "path key must start with '/'")
            continue
        try:
            item = resolver.resolve(item)
        except ReconInputError as exc:
            out.note("invalid_path", str(exc))
            continue
        if not isinstance(item, Mapping):
            out.note("invalid_path", f"path item {path[:80]!r} is not an object")
            continue
        shared = _params(item.get("parameters"), "path-level", resolver, out)
        for key, op in item.items():
            if key in _PATH_ITEM_KEYS or (isinstance(key, str) and key.startswith("x-")):
                continue
            method = str(key).upper()
            if method not in METHOD_ORDER:
                out.note("unsupported_method", f"{str(key)[:20]} {path[:80]}")
                continue
            if not isinstance(op, Mapping):
                out.note("invalid_operation", f"{method} {path[:80]} is not an object")
                continue
            count += 1
            if count > MAX_OPERATIONS:
                raise ReconInputError("OpenAPI document has too many operations")
            merged = dict(shared)
            merged.update(_params(op.get("parameters"), "operation", resolver, out))
            params = [DiscoveredParam(n, loc, t) for (n, loc), t in merged.items()]
            existing = {(p.name, p.location) for p in params}
            params += [
                DiscoveredParam(n, "body", t)
                for n, t in _body_params(op, resolver, out)
                if (n, "body") not in existing
            ]
            auth, names = _requirements(op.get("security", top_security))
            required_schemes += names
            out.endpoints.append(
                DiscoveredEndpoint(
                    method,
                    _join(base, path),
                    _SRC,
                    content_type=_response_type(op),
                    auth_required=auth,
                    params=tuple(params),
                )
            )

    for name in dict.fromkeys(required_schemes):
        try:
            evidence = _scheme_evidence(resolver.resolve(schemes.get(name)), name)
        except ReconInputError:
            evidence = None
        if evidence is not None:
            out.evidence.append(evidence)
    return out
