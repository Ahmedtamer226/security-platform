"""Attack Surface Map (ASM) - the output of recon (M02-01) and the input of
every attack engine and the orchestrator (M03).

Contract: ``shared/contracts/schemas/attack_surface_map.schema.json``.
Every endpoint records its ``source`` - the oral-defence evidence that
discovery was dynamic and nothing was hard-coded to one target app.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field, StrictBool, model_validator

from red_team.models.common import (
    ContractModel,
    EndpointId,
    FormId,
    HttpMethod,
    HttpUrlStr,
    UtcTimestamp,
    UuidV4,
)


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


class Param(ContractModel):
    name: str = Field(min_length=1, max_length=256)
    location: ParamLocation
    type: ParamType


class Endpoint(ContractModel):
    id: EndpointId
    url: HttpUrlStr
    method: HttpMethod
    source: EndpointSource
    content_type: str | None = Field(default=None, max_length=256)
    auth_required: StrictBool = False
    params: list[Param] = Field(default_factory=list)


class Form(ContractModel):
    id: FormId
    action: str = Field(min_length=1, max_length=2048)  # path or absolute URL, as found
    method: FormMethod  # HTML forms only submit GET or POST
    fields: list[str] = Field(default_factory=list)
    csrf: StrictBool


class Cookie(ContractModel):
    name: str = Field(min_length=1, max_length=256)
    http_only: StrictBool
    secure: StrictBool | None = None
    same_site: SameSite | None = None


class SessionInfo(ContractModel):
    auth_type: AuthType
    login_endpoint: EndpointId | None = None
    token_location: str | None = Field(
        default=None, pattern=r"^(header|cookie|body):[A-Za-z0-9_\-.$\[\]]+$"
    )


class AttackSurfaceMap(ContractModel):
    asm_version: Literal["1.0"]
    exercise_run_id: UuidV4
    target: HttpUrlStr
    #: Plan rule 7: discovery never grants scope. Recon writes False for any
    #: newly discovered target; only the scope guard + a human can set True.
    in_scope: StrictBool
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

        if len(set(self.sources_used)) != len(self.sources_used):
            raise ValueError("sources_used must not contain duplicates")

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
