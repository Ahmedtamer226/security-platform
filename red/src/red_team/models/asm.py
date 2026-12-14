"""Attack Surface Map (ASM) - the output of recon (M02-01) and the input of
every attack engine and the orchestrator (M03).

Contract: ``shared/contracts/schemas/attack_surface_map.schema.json``.
Every endpoint records its ``source`` - the oral-defence evidence that
discovery was dynamic and nothing was hard-coded to one target app.

Each class subclasses the model generated from that schema (STD s.10, ADR-004
D8; ``platform_contracts.attack_surface_map_schema``), so field names, order and
constraints come from the generated code. Red overrides only:

* enums, with Red's ``StrEnum`` (``tests/contract/test_generated_models.py``
  checks their values against the generated enums);
* ``exercise_run_id`` (``UuidV4``) and ``generated_at`` (``UtcTimestamp``);
* nested fields, so they hold the Red subclasses;
* ``params`` and ``fields``: the generator makes these optional arrays nullable,
  which the schema does not allow; Red keeps them non-null with ``[]`` as default.

The cross-reference rules in :class:`AttackSurfaceMap` are Red's own. The
schema's ``uniqueItems`` on ``sources_used`` is enforced by the generated model.
"""

from __future__ import annotations

from enum import StrEnum

from platform_contracts import attack_surface_map_schema as gen
from pydantic import Field, StrictStr, model_validator

from red_team.models.common import ContractModel, HttpMethod, UtcTimestamp, UuidV4


class EndpointSource(StrEnum):
    CRAWL = "crawl"
    JS = "js"
    OPENAPI = "openapi"
    HAR = "har"


class ParamLocation(StrEnum):
    QUERY = "query"
    BODY = "body"
    PATH = "path"
    HEADER = "header"
    COOKIE = "cookie"


class ParamType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    NUMBER = "number"
    BOOLEAN = "boolean"
    OBJECT = "object"
    ARRAY = "array"


class AuthType(StrEnum):
    JWT = "jwt"
    COOKIE = "cookie"
    BASIC = "basic"
    NONE = "none"


class FormMethod(StrEnum):
    GET = "GET"
    POST = "POST"


class SameSite(StrEnum):
    STRICT = "Strict"
    LAX = "Lax"
    NONE = "None"


class Param(gen.Param, ContractModel):
    location: ParamLocation
    type: ParamType


class Endpoint(gen.Endpoint, ContractModel):
    method: HttpMethod
    source: EndpointSource
    params: list[Param] = Field(default_factory=list)


class Form(gen.Form, ContractModel):
    # ``action`` is a path or absolute URL, as found.
    method: FormMethod  # HTML forms only submit GET or POST
    fields: list[StrictStr] = Field(default_factory=list)


class Cookie(gen.Cookie, ContractModel):
    same_site: SameSite | None = None


class SessionInfo(gen.SessionInfo, ContractModel):
    auth_type: AuthType


class AttackSurfaceMap(gen.AttackSurfaceMap, ContractModel):
    #: ``in_scope``, plan rule 7: discovery never grants scope. Recon writes False
    #: for any newly discovered target; only the scope guard + a human can set True.
    exercise_run_id: UuidV4
    generated_at: UtcTimestamp
    endpoints: list[Endpoint]
    forms: list[Form]
    cookies: list[Cookie]
    session: SessionInfo | None = None
    sources_used: list[EndpointSource]

    @model_validator(mode="after")
    def _check_internal_consistency(self) -> AttackSurfaceMap:
        ids = [e.id for e in self.endpoints] + [f.id for f in self.forms]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate local ids: {dupes}")

        missing = {e.source for e in self.endpoints} - set(self.sources_used)
        if missing:
            raise ValueError(
                f"endpoint sources {sorted(s.value for s in missing)} "
                "are not listed in sources_used"
            )

        if self.session and self.session.login_endpoint:
            if self.session.login_endpoint not in {e.id for e in self.endpoints}:
                raise ValueError(
                    f"session.login_endpoint {self.session.login_endpoint!r} is not an endpoint id"
                )
        return self

    def endpoint(self, endpoint_id: str) -> Endpoint:
        """Look up an endpoint by its local id."""
        for e in self.endpoints:
            if e.id == endpoint_id:
                return e
        raise KeyError(endpoint_id)
