"""Session detection for the Attack Surface Map ``session`` block (M02-01).

Input is evidence the importers collected (never the token or cookie *values*):

* OpenAPI ``securitySchemes``: HTTP bearer (JWT), HTTP basic, API key in a cookie.
* HAR: an ``Authorization: Bearer <JWT-shaped>`` or ``Basic`` request header, a
  JWT-shaped cookie or JSON response field, a session-like ``Set-Cookie``. Evidence
  from a *response* names the request that issued it (:attr:`SessionEvidence.endpoint`).
* Crawl and HAR cookies: a session-like cookie name (:func:`cookie_evidence`).

Rules (deterministic):

* No evidence -> ``None`` (unknown). ``auth_type: "none"`` is never inferred: absence
  of evidence is not evidence that the target has no authentication.
* The evidence chosen is: the most authoritative source (openapi > har > crawl > js);
  then the most specific type (``jwt`` > ``basic`` > ``cookie``); then where the token
  is *sent* (``header`` > ``cookie`` > ``body``: a token issued in a login response body
  is replayed in the header); then first seen.
* ``token_location`` is that evidence's location, if it fits the contract pattern.
* ``login_endpoint``: among ``POST`` endpoints that a capture shows issuing a token, or
  whose last path segment is a login word, the best by (issued a token, strong word
  ``login``/``signin``/``authenticate`` over weak ``auth``/``session``/``token``,
  lowest id).
* **Ambiguity is reported, not hidden.** The contract holds one ``session``; the
  :class:`SessionAnalysis` also lists the other mechanisms seen
  (``multiple_auth_mechanisms``) and every login candidate, and flags a tie between
  the best two (``multiple_login_endpoints``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from red_team.recon.discovery import SOURCE_RANK, DiscoveredCookie, SessionEvidence

#: Base64url header.payload.signature with a JSON header (``eyJ`` = ``{"``).
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{0,}")
_TOKEN_LOCATION_RE = re.compile(r"(header|cookie|body):[A-Za-z0-9_\-.$\[\]]+")
_SESSION_COOKIE_RE = re.compile(
    r"sess|^sid$|^connect\.sid$|auth|token|jwt|^remember", re.IGNORECASE
)
_STRONG_LOGIN_RE = re.compile(r"login|log-in|signin|sign-in|authenticate", re.IGNORECASE)
_WEAK_LOGIN_RE = re.compile(r"auth|session|sessions|token", re.IGNORECASE)
_TYPE_PRIORITY = {"jwt": 0, "basic": 1, "cookie": 2}
_LOCATION_PRIORITY = {"header": 0, "cookie": 1, "body": 2}

AMBIGUOUS_AUTH = "multiple_auth_mechanisms"
AMBIGUOUS_LOGIN = "multiple_login_endpoints"

#: Maps an evidence ``(method, url)`` to the endpoint id it was merged into.
EndpointLookup = Callable[[str, str], str | None]


@dataclass(frozen=True, slots=True)
class SessionAnalysis:
    session: dict[str, str | None] | None
    #: Distinct ``(auth_type, token_location)`` seen besides the chosen one, best first.
    alternatives: tuple[tuple[str, str | None], ...]
    #: Every login candidate id, best first.
    login_candidates: tuple[str, ...]
    ambiguities: tuple[str, ...]


def is_jwt_shaped(value: object) -> bool:
    return isinstance(value, str) and JWT_RE.fullmatch(value.strip()) is not None


def token_location(kind: str, name: str) -> str | None:
    """``kind:name`` if it fits the ASM pattern, else ``None`` (never a raw value)."""
    loc = f"{kind}:{name}"
    return loc if len(loc) <= 256 and _TOKEN_LOCATION_RE.fullmatch(loc) else None


def cookie_evidence(cookies: Iterable[DiscoveredCookie]) -> list[SessionEvidence]:
    """A session-like cookie name is evidence of cookie sessions."""
    return [
        SessionEvidence(c.source, "cookie", token_location("cookie", c.name))
        for c in cookies
        if _SESSION_COOKIE_RE.search(c.name)
    ]


def _clean_location(location: str | None) -> str | None:
    return location if location is not None and _TOKEN_LOCATION_RE.fullmatch(location) else None


def _evidence_key(indexed: tuple[int, SessionEvidence]) -> tuple[int, int, int, int]:
    i, e = indexed
    location = _clean_location(e.token_location)
    kind = _LOCATION_PRIORITY[location.split(":", 1)[0]] if location else len(_LOCATION_PRIORITY)
    return SOURCE_RANK[e.source], _TYPE_PRIORITY[e.auth_type], kind, i


def _login_candidates(
    endpoints: Sequence[dict[str, object]],
    evidence: Sequence[SessionEvidence],
    lookup: EndpointLookup | None,
) -> list[tuple[tuple[int, int, str], str]]:
    issuers: set[str] = set()
    if lookup is not None:
        for e in evidence:
            if e.endpoint is not None:
                ep_id = lookup(*e.endpoint)
                if ep_id is not None:
                    issuers.add(ep_id)
    ranked = []
    for ep in endpoints:
        ep_id = str(ep["id"])
        if ep["method"] != "POST":
            continue
        segments = [s for s in urlsplit(str(ep["url"])).path.split("/") if s]
        last = segments[-1] if segments else ""
        strength = (
            0 if _STRONG_LOGIN_RE.fullmatch(last) else 1 if _WEAK_LOGIN_RE.fullmatch(last) else 2
        )
        issued = ep_id in issuers
        if issued or strength < 2:
            ranked.append(((0 if issued else 1, strength, ep_id), ep_id))
    return sorted(ranked)


def find_login_endpoint(
    endpoints: Sequence[dict[str, object]],
    evidence: Sequence[SessionEvidence] = (),
    lookup: EndpointLookup | None = None,
) -> str | None:
    ranked = _login_candidates(endpoints, evidence, lookup)
    return ranked[0][1] if ranked else None


def analyse_session(
    endpoints: Sequence[dict[str, object]],
    evidence: Sequence[SessionEvidence],
    lookup: EndpointLookup | None = None,
) -> SessionAnalysis:
    usable = [e for e in evidence if e.auth_type in _TYPE_PRIORITY]
    # A session-like cookie name is redundant when that cookie is known to carry a JWT.
    jwt_cookies = {e.token_location for e in usable if e.auth_type == "jwt"}
    usable = [
        e for e in usable if not (e.auth_type == "cookie" and e.token_location in jwt_cookies)
    ]
    if not usable:
        return SessionAnalysis(None, (), (), ())
    ordered = [e for _, e in sorted(enumerate(usable), key=_evidence_key)]
    best = ordered[0]
    chosen = (best.auth_type, _clean_location(best.token_location))
    alternatives = tuple(
        dict.fromkeys(
            (e.auth_type, _clean_location(e.token_location))
            for e in ordered[1:]
            if (e.auth_type, _clean_location(e.token_location)) != chosen
        )
    )
    ranked = _login_candidates(endpoints, usable, lookup)
    ambiguities = []
    if any(auth_type != best.auth_type for auth_type, _ in alternatives):
        ambiguities.append(AMBIGUOUS_AUTH)
    if len(ranked) > 1 and ranked[0][0][:2] == ranked[1][0][:2]:
        ambiguities.append(AMBIGUOUS_LOGIN)
    session = {
        "auth_type": best.auth_type,
        "login_endpoint": ranked[0][1] if ranked else None,
        "token_location": chosen[1],
    }
    return SessionAnalysis(
        session, alternatives, tuple(ep_id for _, ep_id in ranked), tuple(ambiguities)
    )


def detect_session(
    endpoints: Sequence[dict[str, object]],
    evidence: Sequence[SessionEvidence],
    lookup: EndpointLookup | None = None,
) -> dict[str, str | None] | None:
    """The ASM ``session`` block alone (see :func:`analyse_session` for the full picture)."""
    return analyse_session(endpoints, evidence, lookup).session
