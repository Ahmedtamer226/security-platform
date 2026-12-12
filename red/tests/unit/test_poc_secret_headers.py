"""Strict validation of secret-bearing PoC headers (models/poc.py, PoC v1.0).

Sensitive header values (Authorization, Cookie, Proxy-Authorization, X-API-Key,
X-Auth-Token) may carry only ``{{sN.name}}`` placeholders, optionally after a
Bearer / Basic / Token prefix (A2: ``REDACTED`` and the old ``TOKEN_FROM_Sx``
are rejected). The check covers the whole string: no trailing newline, no
CR/LF anywhere, no surrounding whitespace.
"""

from __future__ import annotations

import copy
import json

import pytest
from pydantic import ValidationError

from red_team.models import PocReplay
from red_team.models.poc import (
    SAFE_COOKIE_VALUE_RE,
    SAFE_SECRET_VALUE_RE,
    SENSITIVE_HEADERS,
    BenignRequest,
    _check_sensitive_headers,
)

# ---- accepted formats -------------------------------------------------------------------

VALID_SECRET = [
    "{{s1.token}}",
    "Bearer {{s1.token}}",
    "Basic {{s1.basic}}",
    "Token {{s10.api_key}}",
    "Bearer  {{s1.token}}",  # several spaces
    "Bearer\t{{s1.token}}",  # HTAB is legal in HTTP field values
    "Bearer {{s1.token}}; sid={{s1.sid}}",
    "{{s1.token}};sid={{s2.sid}};csrf={{s2._csrf2}}",
]
VALID_COOKIE = [
    "token={{s1.token}}",
    "token={{s1.token}}; lang={{s2.lang}}",
    "a-b_c={{s3.v}};d={{s3.w}}",
]

# ---- rejected values ----------------------------------------------------------------------

LINE_BREAKS = {
    "trailing LF": "Bearer {{s1.token}}\n",
    "trailing CRLF": "Bearer {{s1.token}}\r\n",
    "trailing CR": "Bearer {{s1.token}}\r",
    "leading LF": "\nBearer {{s1.token}}",
    "LF after scheme": "Bearer\n{{s1.token}}",
    "CRLF after scheme": "Bearer\r\n{{s1.token}}",
    "LF in param list": "{{s1.token}};\na={{s1.b}}",
    "CRLF header injection": "Bearer {{s1.token}}\r\nX-Injected: 1",
    "obs-fold": "Bearer\r\n {{s1.token}}",
}
OTHER_CONTROLS = {
    "NUL": "Bearer {{s1.token}}\x00",
    "vertical tab": "Bearer\x0b{{s1.token}}",
    "form feed": "Bearer\x0c{{s1.token}}",
    "DEL": "Bearer {{s1.token}}\x7f",
}
WHITESPACE = {
    "leading space": " Bearer {{s1.token}}",
    "trailing space": "Bearer {{s1.token}} ",
    "trailing tab": "Bearer {{s1.token}}\t",
}
NOT_APPROVED = {
    "REDACTED (A2)": "REDACTED",
    "Bearer REDACTED (A2)": "Bearer REDACTED",
    "legacy TOKEN_FROM_S1": "TOKEN_FROM_S1",
    "legacy Bearer TOKEN_FROM_S1": "Bearer TOKEN_FROM_S1",
    "REDACTED param": "Bearer {{s1.token}}; sid=REDACTED",
}
MALFORMED = {
    "empty": "",
    "live JWT": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
    "live basic": "Basic YWxpY2U6cGFzcw==",
    "placeholder + extra": "{{s1.token}} extra",
    "text + placeholder": "x{{s1.token}}",
    "no name": "{{s1}}",
    "no step": "{{token}}",
    "spaces inside": "{{ s1.token }}",
    "step s0": "{{s0.token}}",
    "step s11": "{{s11.token}}",
    "upper-case step": "{{S1.token}}",
    "name starts with digit": "{{s1.1token}}",
    "name with dash": "{{s1.my-token}}",
    "single braces": "{s1.token}",
    "unclosed": "{{s1.token}",
    "unknown scheme": "Digest {{s1.token}}",
    "scheme without value": "Bearer ",
    "lower-case scheme": "bearer {{s1.token}}",
    "live param": "{{s1.token}}; sid=abc123",
    "dangling separator": "{{s1.token}};",
}
COOKIE_BAD = {
    "trailing LF": "token={{s1.token}}\n",
    "trailing CRLF": "token={{s1.token}}\r\n",
    "LF between cookies": "token={{s1.token}};\nlang={{s1.l}}",
    "leading space": " token={{s1.token}}",
    "trailing space": "token={{s1.token}} ",
    "live value": "token=abc123",
    "REDACTED (A2)": "token=REDACTED",
    "legacy": "token=TOKEN_FROM_S1",
    "bare placeholder": "{{s1.token}}",
    "bearer form": "Bearer {{s1.token}}",
}
INVALID_SECRET = {**LINE_BREAKS, **OTHER_CONTROLS, **WHITESPACE, **NOT_APPROVED, **MALFORMED}


def _ids(d: dict[str, str]) -> list[str]:
    return list(d.keys())


# ---- the check function directly ------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SENSITIVE_HEADERS - {"cookie"}))
@pytest.mark.parametrize("value", VALID_SECRET)
def test_secret_headers_accept_placeholders(name: str, value: str) -> None:
    assert _check_sensitive_headers({name: value}) == {name: value}


@pytest.mark.parametrize("value", VALID_COOKIE)
def test_cookie_accepts_placeholders(value: str) -> None:
    assert _check_sensitive_headers({"Cookie": value}) == {"Cookie": value}


@pytest.mark.parametrize("name", sorted(SENSITIVE_HEADERS - {"cookie"}))
@pytest.mark.parametrize("value", INVALID_SECRET.values(), ids=_ids(INVALID_SECRET))
def test_secret_headers_reject_invalid(name: str, value: str) -> None:
    with pytest.raises(ValueError):
        _check_sensitive_headers({name: value})


@pytest.mark.parametrize("value", COOKIE_BAD.values(), ids=_ids(COOKIE_BAD))
def test_cookie_rejects_invalid(value: str) -> None:
    with pytest.raises(ValueError):
        _check_sensitive_headers({"Cookie": value})


@pytest.mark.parametrize("name", ["Authorization", "AUTHORIZATION", "x-Api-Key"])
def test_header_names_are_case_insensitive(name: str) -> None:
    with pytest.raises(ValueError):
        _check_sensitive_headers({name: "REDACTED"})


def test_control_characters_get_a_specific_message() -> None:
    with pytest.raises(ValueError, match="control characters"):
        _check_sensitive_headers({"Authorization": "Bearer\r\n{{s1.token}}"})


def test_live_secret_gets_the_placeholder_message() -> None:
    with pytest.raises(ValueError, match=r"\{\{sN.name\}\} placeholder"):
        _check_sensitive_headers({"Authorization": "Bearer abc"})


def test_non_sensitive_headers_are_not_inspected() -> None:
    h = {"Content-Type": "application/json", "X-Trace": "REDACTED or anything"}
    assert _check_sensitive_headers(h) == h


def test_model_patterns_equal_the_shared_schema_patterns(schemas: dict) -> None:
    """One source of truth: the regexes are copied verbatim from the schema file."""
    props = schemas["poc"]["$defs"]["headers"]["patternProperties"]
    secret, cookie = (v["pattern"] for v in props.values())
    assert SAFE_SECRET_VALUE_RE.pattern == secret
    assert SAFE_COOKIE_VALUE_RE.pattern == cookie


# ---- through the model: Python and JSON validation paths --------------------------------------
# poc_chain_idor step s2 depends on s1, which extracts token and basket_id.


def _with_auth(fixture_doc, value: str) -> dict:
    doc = copy.deepcopy(fixture_doc("poc_chain_idor"))
    doc["steps"][1]["headers"] = {"Authorization": value}
    return doc


def _validate_both(doc: dict) -> None:
    PocReplay.model_validate(doc)
    PocReplay.model_validate_json(json.dumps(doc))


@pytest.mark.parametrize(
    "value",
    ["Bearer {{s1.token}}", "{{s1.token}}", "Bearer\t{{s1.token}}", "Token {{s1.basket_id}}"],
)
def test_step_headers_accept_placeholders_python_and_json(fixture_doc, value: str) -> None:
    _validate_both(_with_auth(fixture_doc, value))


@pytest.mark.parametrize(
    "value",
    [
        *LINE_BREAKS.values(),
        *WHITESPACE.values(),
        *NOT_APPROVED.values(),
        "Bearer {{s1.token}}\x00",
        "Basic abc",
    ],
)
def test_step_headers_reject_python_and_json(fixture_doc, value: str) -> None:
    doc = _with_auth(fixture_doc, value)
    with pytest.raises(ValidationError):
        PocReplay.model_validate(doc)
    with pytest.raises(ValidationError):
        PocReplay.model_validate_json(json.dumps(doc))  # "\n" arrives as a JSON escape


def test_step_header_assignment_is_also_strict(fixture_doc) -> None:
    poc = PocReplay.model_validate(fixture_doc("poc_chain_idor"))
    with pytest.raises(ValidationError):
        poc.steps[1].headers = {"Authorization": "Bearer {{s1.token}}\n"}
    assert poc.steps[1].headers == {"Authorization": "Bearer {{s1.token}}"}


BENIGN = {"method": "GET", "url": "http://juice-shop.lab:3000/"}


@pytest.mark.parametrize("value", ["{{s1.token}}", "Bearer {{s1.token}}"])
def test_benign_request_accepts_placeholders(value: str) -> None:
    BenignRequest(**BENIGN, headers={"Authorization": value})
    BenignRequest.model_validate_json(
        json.dumps({**BENIGN, "headers": {"Cookie": "s=" + value.split()[-1]}})
    )


@pytest.mark.parametrize(
    "value",
    ["{{s1.token}}\n", "{{s1.token}}\r\n", " {{s1.token}}", "Bearer\n{{s1.token}}", "REDACTED"],
)
def test_benign_request_rejects_python_and_json(value: str) -> None:
    payload = {**BENIGN, "headers": {"Authorization": value}}
    with pytest.raises(ValidationError):
        BenignRequest.model_validate(payload)
    with pytest.raises(ValidationError):
        BenignRequest.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize("name", ["poc_chain_idor", "poc_reflected_xss"])
def test_existing_poc_fixtures_still_validate(fixture_doc, name: str) -> None:
    _validate_both(fixture_doc(name))
