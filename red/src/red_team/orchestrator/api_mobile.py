"""M02-05 API & mobile probing engine (SRS M02-05, P1).

"Ingest captured mobile REST/GraphQL traffic or OpenAPI specs to uncover Broken Object-Level
Authorization (BOLA), weak JWT/bearer token validation, and exposed debug endpoints."

Detection logic only: it plugs into the :mod:`~red_team.orchestrator.engine` harness, so the
loop governor, scope guard, memory and the R1 verify-then-promote gate all apply. The API
endpoints it works on come from recon (a HAR capture or an OpenAPI/GraphQL spec, M02-01);
this module is given hypotheses to test, not a surface to crawl.

Three families, matching the three listed flaws:

* **BOLA** - Broken Object-Level Authorization is horizontal/vertical IDOR against an API
  object endpoint, which is exactly the M02-03 :class:`ObjectAccessHypothesis`. Rather than
  re-implement it, this engine *delegates BOLA to* :class:`BusinessLogicEngine`: the caller
  supplies :class:`ObjectAccessHypothesis` objects built from the API recon, and they verify
  deterministically as ``cross_account`` candidates through the same gate. Reuse, not a
  rebuild.
* **Weak JWT / bearer validation** (``jwt``) - replay a *forged* token (``alg:none``, a
  tampered claim with a broken signature, an expired token) against a protected endpoint. If
  the API accepts it where it rejects a garbage token, validation is weak.
* **Exposed debug endpoints** (``debug``) - request an unauthenticated diagnostic surface
  (``/actuator``, ``/debug``, a GraphQL introspection dump, ``/.env``). If it answers 200
  with a diagnostic marker, it is exposed.

The last two cannot be expressed as a PoC v1.0 replay today, so they are reported as flagged
:class:`ApiWeakness` detections (never a finding, never through the gate), the same approach
M02-02 takes for error-based SQLi/CORS/clickjacking:

* there is no evidence type for an **authentication bypass** (forged token accepted) or for
  **information disclosure** (a debug surface), and
* a forged token cannot live in a PoC ``Authorization`` header: the contract requires that
  header to be a ``{{step.token}}`` placeholder extracted from a login response, which a
  self-minted token is not.

Both gaps are additional cases for the PoC v1.1 proposal (ADR-005); until the team approves
an evidence taxonomy for them, these stay detections. The forged tokens themselves are
crafted by the caller (recon/M02-01) and are synthetic lab values; this module only replays
them as probes, so no self-minted credential ever reaches a PoC artifact.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from red_team.models.asm import Endpoint
from red_team.models.poc import PocCandidate
from red_team.orchestrator.business_logic import BusinessLogicEngine, ObjectAccessHypothesis
from red_team.orchestrator.engine import ProbeSpec, Session
from red_team.orchestrator.memory import AttemptOutcome

DEFAULT_REJECT_STATUSES: tuple[int, ...] = (401, 403)


@dataclass(frozen=True, slots=True)
class ApiWeakness:
    """A detected API/mobile weakness that is not yet a PoC (module docstring on why)."""

    technique: str
    endpoint_url: str
    detail: str
    severity: str  # "high" | "medium" | "low"
    status: int | None = None


@dataclass(frozen=True, slots=True)
class JwtValidationHypothesis:
    """Replay forged bearer tokens against a protected endpoint to test token validation."""

    asset_id: str
    endpoint: Endpoint  # the protected endpoint (dedup identity)
    url: str  # the protected URL to call
    forged_tokens: Mapping[str, str]  # label -> synthetic forged token (crafted by recon)
    method: str = "GET"
    reject_statuses: Sequence[int] = DEFAULT_REJECT_STATUSES
    severity: str = "high"


@dataclass(frozen=True, slots=True)
class DebugEndpointHypothesis:
    """Request an unauthenticated diagnostic surface and look for a disclosure marker."""

    asset_id: str
    endpoint: Endpoint
    url: str
    markers: Sequence[str]  # substrings that mark a genuine diagnostic response
    method: str = "GET"
    severity: str = "medium"


@dataclass(slots=True)
class ApiMobileEngine:
    """An M02-05 engine. Yields verified BOLA candidates; records JWT/debug weaknesses."""

    bola: Sequence[ObjectAccessHypothesis] = ()
    jwt: Sequence[JwtValidationHypothesis] = ()
    debug: Sequence[DebugEndpointHypothesis] = ()
    name: str = "api-mobile"
    weaknesses: list[ApiWeakness] = field(default_factory=list)

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        # BOLA is M02-03 object-access against API endpoints: delegate it unchanged. The
        # inner engine logs in and verifies; its candidates flow straight out of this one.
        yield from BusinessLogicEngine(tuple(self.bola)).discover(session)
        # The forged-token and debug-surface probes authenticate nothing, so they do not
        # collide with BOLA's login dedup.
        for hypothesis in self.jwt:
            self._check_jwt(session, hypothesis)
        for hypothesis in self.debug:
            self._check_debug(session, hypothesis)

    def _check_jwt(self, session: Session, hypothesis: JwtValidationHypothesis) -> None:
        session.begin_step()
        reject = set(hypothesis.reject_statuses)
        for label, token in hypothesis.forged_tokens.items():
            result = session.send(
                ProbeSpec(
                    endpoint=hypothesis.endpoint,
                    technique=f"jwt.{label}",
                    payload={"jwt": label, "url": hypothesis.url},
                    method=hypothesis.method,
                    url=hypothesis.url,
                    headers={"Authorization": f"Bearer {token}"},
                )
            )
            if result.skipped:
                continue
            accepted = (
                result.status is not None and result.status < 400 and result.status not in reject
            )
            session.record(
                result,
                AttemptOutcome.CANDIDATE if accepted else AttemptOutcome.FAILED,
            )
            if accepted:
                self.weaknesses.append(
                    ApiWeakness(
                        technique=f"jwt.{label}",
                        endpoint_url=hypothesis.url,
                        detail=(
                            f"forged bearer token '{label}' accepted (status {result.status}); "
                            "token validation is weak"
                        ),
                        severity=hypothesis.severity,
                        status=result.status,
                    )
                )

    def _check_debug(self, session: Session, hypothesis: DebugEndpointHypothesis) -> None:
        session.begin_step()
        result = session.send(
            ProbeSpec(
                endpoint=hypothesis.endpoint,
                technique="debug.exposed",
                payload={"debug": hypothesis.url},
                method=hypothesis.method,
                url=hypothesis.url,
            )
        )
        if result.skipped:
            return
        matched = [m for m in hypothesis.markers if m in result.body]
        exposed = result.status == 200 and bool(matched)
        session.record(result, AttemptOutcome.CANDIDATE if exposed else AttemptOutcome.FAILED)
        if exposed:
            self.weaknesses.append(
                ApiWeakness(
                    technique="debug.exposed",
                    endpoint_url=hypothesis.url,
                    detail=f"debug endpoint exposed without auth (matched {matched})",
                    severity=hypothesis.severity,
                    status=result.status,
                )
            )
