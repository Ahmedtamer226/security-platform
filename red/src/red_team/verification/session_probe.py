"""M02-02 / ADR-005 §6: session fixation / hijacking probe.

The ``evidence_observed`` answer for a ``session_fixation`` PoC: after an attacker
*plants* a session id before login (``FIXATION_COOKIE_RE`` in ``red_team.models.poc``,
sent as a literal ``Cookie`` header -- the one case a step may carry a non-extracted
secret-looking header, and only for this evidence type), does the login response issue
a fresh ``Set-Cookie`` that rotates it? If not, the planted id is still the
authenticated session afterwards -- the vulnerability. A safe app always rotates the
session id on privilege change (login), so the control is the same flow against a
fixation-safe app.

Offline-testable: the planted name/value are given at construction (the PoC author
already knows them, since the PoC itself sent them), and the decision reads only the
login step's own recorded ``Set-Cookie`` -- no external sampler, unlike the timing and
content-diff probes, because the proof is self-contained in that one response.
"""

from __future__ import annotations

from red_team.models.poc import EvidenceType, Verifier
from red_team.verification.probes import Observation, ResponseView


def _cookie_value(set_cookie_header: str, name: str) -> str | None:
    """The value ``name`` is set to in a ``Set-Cookie`` header, or ``None``.

    Handles the one cookie-setting case this probe cares about (a single ``Set-Cookie``
    for the planted cookie's name); multiple ``Set-Cookie`` headers folded by the HTTP
    client into one comma-joined string are not split here -- a limitation, not a
    silent false negative, since an unparsed value never equals the planted one.
    """
    for part in set_cookie_header.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        if key.strip() == name:
            return value.strip()
    return None


class SessionCheckProbe:
    """Session-fixation probe (module docstring). Verifier: ``session_check``."""

    verifier: Verifier | None = Verifier.SESSION_CHECK

    def __init__(self, planted_cookie_name: str, planted_cookie_value: str) -> None:
        if not planted_cookie_name or not planted_cookie_value:
            raise ValueError("SessionCheckProbe needs the planted cookie's name and value")
        self._name = planted_cookie_name
        self._value = planted_cookie_value

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        if evidence_type is not EvidenceType.SESSION_FIXATION:
            return Observation.UNAVAILABLE
        set_cookie = response.headers.get("set-cookie")
        if set_cookie is None:
            # No Set-Cookie at all on the login response: nothing rotated the id.
            return Observation.OBSERVED
        new_value = _cookie_value(set_cookie, self._name)
        rotated = new_value is not None and new_value != self._value
        return Observation.NOT_OBSERVED if rotated else Observation.OBSERVED
