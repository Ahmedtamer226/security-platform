"""Session detection for the ASM ``session`` block, as its own capability."""

from __future__ import annotations

import pytest

from red_team.models.asm import EndpointSource
from red_team.recon.discovery import DiscoveredCookie, SessionEvidence
from red_team.recon.session import (
    AMBIGUOUS_AUTH,
    AMBIGUOUS_LOGIN,
    SessionAnalysis,
    analyse_session,
    cookie_evidence,
    detect_session,
    find_login_endpoint,
    is_jwt_shaped,
    token_location,
)

OA, HAR, CRAWL, JS = (
    EndpointSource.OPENAPI,
    EndpointSource.HAR,
    EndpointSource.CRAWL,
    EndpointSource.JS,
)
B = "http://juice-shop.lab:3000"


def _ep(i: int, method: str, path: str) -> dict[str, object]:
    return {"id": f"ep-{i:03d}", "method": method, "url": B + path}


ENDPOINTS = [
    _ep(1, "GET", "/login"),
    _ep(2, "POST", "/api/users"),
    _ep(3, "POST", "/rest/user/login"),
    _ep(4, "POST", "/auth/token"),
]


def test_no_evidence_means_unknown_never_none() -> None:
    assert detect_session(ENDPOINTS, []) is None
    assert detect_session(ENDPOINTS, [SessionEvidence(HAR, "oauth", None)]) is None


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        # most authoritative source first
        (
            [
                SessionEvidence(HAR, "jwt", "header:Authorization"),
                SessionEvidence(OA, "cookie", "cookie:sid"),
            ],
            ("cookie", "cookie:sid"),
        ),
        # same source: most specific type
        (
            [
                SessionEvidence(HAR, "cookie", "cookie:sid"),
                SessionEvidence(HAR, "basic", "header:Authorization"),
                SessionEvidence(HAR, "jwt", "body:auth.token"),
            ],
            ("jwt", "body:auth.token"),
        ),
        # same source and type: first seen
        (
            [
                SessionEvidence(CRAWL, "cookie", "cookie:a"),
                SessionEvidence(CRAWL, "cookie", "cookie:b"),
            ],
            ("cookie", "cookie:a"),
        ),
        # a location outside the contract pattern is dropped, not passed on
        ([SessionEvidence(JS, "jwt", "header:Bad Header")], ("jwt", None)),
        ([SessionEvidence(JS, "jwt", None)], ("jwt", None)),
    ],
)
def test_choice_of_evidence(
    evidence: list[SessionEvidence], expected: tuple[str, str | None]
) -> None:
    session = detect_session(ENDPOINTS, evidence)
    assert session is not None
    assert (session["auth_type"], session["token_location"]) == expected
    assert session["login_endpoint"] == "ep-003"


@pytest.mark.parametrize(
    ("endpoints", "expected"),
    [
        (ENDPOINTS, "ep-003"),
        ([_ep(9, "POST", "/signin"), _ep(2, "POST", "/session")], "ep-009"),  # strong word
        ([_ep(9, "POST", "/login"), _ep(2, "POST", "/signin")], "ep-002"),  # tie: lowest id
        ([_ep(1, "GET", "/login"), _ep(2, "PUT", "/login")], None),  # POST only
        (
            [_ep(1, "POST", "/login/help"), _ep(2, "POST", "/blogin")],
            None,
        ),  # last segment, whole word
        ([_ep(1, "POST", "/{login}"), _ep(2, "POST", "/")], None),
        ([_ep(1, "POST", "/api/Authenticate/")], "ep-001"),
        ([], None),
    ],
)
def test_login_endpoint(endpoints: list[dict[str, object]], expected: str | None) -> None:
    assert find_login_endpoint(endpoints) == expected


def test_cookie_evidence_from_session_like_names() -> None:
    names = [
        "sessionid",
        "PHPSESSID",
        "sid",
        "connect.sid",
        "auth_token",
        "jwt",
        "remember_me",
        "language",
        "sidebar",
        "consent",
        "bad name",
    ]
    cookies = [DiscoveredCookie(n, True, False, None, CRAWL) for n in names]
    assert [(e.auth_type, e.token_location) for e in cookie_evidence(cookies)] == [
        ("cookie", "cookie:sessionid"),
        ("cookie", "cookie:PHPSESSID"),
        ("cookie", "cookie:sid"),
        ("cookie", "cookie:connect.sid"),
        ("cookie", "cookie:auth_token"),
        ("cookie", "cookie:jwt"),
        ("cookie", "cookie:remember_me"),
    ]


@pytest.mark.parametrize(
    ("kind", "name", "expected"),
    [
        ("header", "Authorization", "header:Authorization"),
        ("body", "data.items[0].token", "body:data.items[0].token"),
        ("cookie", "a b", None),
        ("cookie", "", None),
        ("query", "t", None),
        ("body", "x" * 300, None),
    ],
)
def test_token_location(kind: str, name: str, expected: str | None) -> None:
    assert token_location(kind, name) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", True),
        ("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.", True),  # unsigned still has the shape
        ("abc.def.ghi", False),
        ("eyJ.short", False),
        ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", False),
        (None, False),
        (123, False),
    ],
)
def test_is_jwt_shaped(value: object, expected: bool) -> None:
    assert is_jwt_shaped(value) is expected


# ---- ambiguity (review, M02-01) -----------------------------------------------------------


def test_token_location_prefers_where_the_token_is_sent() -> None:
    issued = ("POST", B + "/rest/user/login")
    evidence = [
        SessionEvidence(HAR, "jwt", "body:authentication.token", issued),
        SessionEvidence(HAR, "jwt", "cookie:token", issued),
        SessionEvidence(HAR, "jwt", "header:Authorization"),
    ]
    analysis = analyse_session(ENDPOINTS, evidence)
    assert (analysis.session["auth_type"], analysis.session["token_location"]) == (
        "jwt",
        "header:Authorization",
    )
    assert analysis.alternatives == (
        ("jwt", "cookie:token"),
        ("jwt", "body:authentication.token"),
    )
    assert analysis.ambiguities == ()  # one mechanism, several places: not ambiguous


def test_several_mechanisms_are_reported() -> None:
    evidence = [
        SessionEvidence(HAR, "cookie", "cookie:sid"),
        SessionEvidence(HAR, "basic", "header:Authorization"),
        SessionEvidence(CRAWL, "jwt", "header:Authorization"),
        SessionEvidence(HAR, "cookie", "cookie:sid"),  # repeated: listed once
    ]
    analysis = analyse_session(ENDPOINTS, evidence)
    assert (analysis.session["auth_type"], analysis.session["token_location"]) == (
        "basic",
        "header:Authorization",
    )
    assert analysis.alternatives == (("cookie", "cookie:sid"), ("jwt", "header:Authorization"))
    assert analysis.ambiguities == (AMBIGUOUS_AUTH,)


def test_the_endpoint_that_issued_the_token_is_the_login_endpoint() -> None:
    endpoints = [_ep(1, "POST", "/api/login"), _ep(2, "POST", "/api/v2/identity/exchange")]
    issued = ("POST", B + "/api/v2/identity/exchange")
    ids = {issued: "ep-002"}
    evidence = [SessionEvidence(HAR, "jwt", "body:token", issued)]
    analysis = analyse_session(endpoints, evidence, lambda m, u: ids.get((m, u)))
    assert analysis.session["login_endpoint"] == "ep-002"
    assert analysis.login_candidates == ("ep-002", "ep-001")
    assert analysis.ambiguities == ()
    # without a lookup (or an unknown issuer) the word rule applies
    assert analyse_session(endpoints, evidence).session["login_endpoint"] == "ep-001"
    assert analyse_session(endpoints, evidence, lambda m, u: None).login_candidates == ("ep-001",)


@pytest.mark.parametrize(
    ("endpoints", "login", "ambiguous"),
    [
        ([_ep(1, "POST", "/login"), _ep(2, "POST", "/admin/login")], "ep-001", True),
        ([_ep(1, "POST", "/auth"), _ep(2, "POST", "/token")], "ep-001", True),
        ([_ep(1, "POST", "/token"), _ep(2, "POST", "/login")], "ep-002", False),
        ([_ep(1, "POST", "/login")], "ep-001", False),
    ],
)
def test_tied_login_candidates_are_flagged(
    endpoints: list[dict[str, object]], login: str, ambiguous: bool
) -> None:
    analysis = analyse_session(endpoints, [SessionEvidence(HAR, "cookie", "cookie:sid")])
    assert analysis.session["login_endpoint"] == login
    assert (AMBIGUOUS_LOGIN in analysis.ambiguities) is ambiguous


def test_no_evidence_gives_an_empty_analysis() -> None:
    analysis = analyse_session(ENDPOINTS, [])
    assert analysis == SessionAnalysis(None, (), (), ())


def test_a_cookie_known_to_carry_a_jwt_is_one_mechanism_not_two() -> None:
    evidence = [
        SessionEvidence(HAR, "jwt", "header:Authorization"),
        SessionEvidence(HAR, "jwt", "cookie:token"),
        SessionEvidence(HAR, "cookie", "cookie:token"),  # from the cookie name alone
        SessionEvidence(HAR, "cookie", "cookie:sid"),  # a different cookie: still reported
    ]
    analysis = analyse_session(ENDPOINTS, evidence)
    assert analysis.alternatives == (("jwt", "cookie:token"), ("cookie", "cookie:sid"))
    assert analysis.ambiguities == (AMBIGUOUS_AUTH,)
    only_jwt = analyse_session(ENDPOINTS, evidence[:3])
    assert only_jwt.ambiguities == ()
