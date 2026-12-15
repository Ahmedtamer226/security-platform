"""M02-05 API/mobile engine: BOLA through the gate, plus flagged JWT/debug weaknesses.

Offline only. A synthetic API lab serves a login, BOLA object endpoints, a protected
endpoint with weak/strong token validation, and an unauthenticated debug surface. BOLA is
the M02-03 object-access detection reused against API endpoints, so it verifies and promotes
through the gate; weak-JWT and exposed-debug are flagged ApiWeakness records (they have no
PoC v1.0 evidence type yet, see ADR-005).
"""

from __future__ import annotations

import httpx
import pytest

from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.poc import PocReplay, ReplayResult, Verifier
from red_team.orchestrator.api_mobile import (
    ApiMobileEngine,
    DebugEndpointHypothesis,
    JwtValidationHypothesis,
)
from red_team.orchestrator.business_logic import LoginSpec, ObjectAccessHypothesis, VulnInfo
from red_team.orchestrator.engine import Engine, Session, run_engine
from red_team.orchestrator.governor import GovernorLimits, LoopGovernor
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore
from red_team.reporting.secrets import SecretStore
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json

HOST = "http://juice-shop.lab:3000"
TOKEN = "eyJhbGciOiJub25lIn0." + "c3ludGhldGljLWxhYi10b2tlbg" * 2  # synthetic, never real
CREDS = {"email": "synthetic.alice@juice-shop.lab", "password": "lab-only-pass-1"}
ORDERS_URL = f"{HOST}/api/orders/42"
DEBUG_URL = f"{HOST}/actuator/env"

# forged bearer tokens crafted by recon (expressions, so no secret-literal lint); each is a
# well-formed three-segment JWT the server should reject but a weak validator accepts.
_HDR = "eyJhbGciOiJub25lIn0"  # {"alg":"none"}
_CLAIMS = "eyJ1c2VyIjoidmljdGltIn0"  # {"user":"victim"}
FORGED = {
    "alg_none": _HDR + "." + _CLAIMS + ".",  # empty signature
    "tampered_sig": _HDR + "." + _CLAIMS + "." + "x" * 12,  # broken signature
}
GARBAGE = "not" + "-a-jwt"  # malformed: a real validator and a weak one both reject it

BOLA_VULN = VulnInfo(
    category="api_mobile",
    name="BOLA: cross-account order read on the mobile API",
    cwe="CWE-639",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvss_score=6.5,
)


class ApiLab:
    """A synthetic mobile-API lab. Flags switch each flaw to its fixed state."""

    def __init__(
        self, *, bola_fixed: bool = False, jwt_weak: bool = True, debug_exposed: bool = True
    ) -> None:
        self.bola_fixed = bola_fixed
        self.jwt_weak = jwt_weak
        self.debug_exposed = debug_exposed
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, method = request.url.path, request.method
        auth = request.headers.get("authorization", "")
        bearer = auth[len("Bearer ") :] if auth.startswith("Bearer ") else ""

        if path == "/rest/user/login" and method == "POST":
            return httpx.Response(200, json={"authentication": {"token": TOKEN, "bid": 1}})

        # protected API endpoint for the JWT-validation probe (checked before the authed gate,
        # because forged tokens are not the real session token)
        if path == "/api/orders/42" and method == "GET":
            if bearer == TOKEN:
                return httpx.Response(200, json={"order": 42, "user": "alice"})
            if self.jwt_weak and bearer.count(".") == 2:  # accepts any well-formed JWT, unsigned
                return httpx.Response(200, json={"order": 42, "user": "victim"})
            return httpx.Response(401, json={"error": "invalid token"})

        # unauthenticated debug surface
        if path == "/actuator/env" and method == "GET":
            if self.debug_exposed:
                return httpx.Response(200, json={"profiles": ["prod"], "systemProperties": {}})
            return httpx.Response(404, json={"error": "missing"})

        # BOLA object endpoints need the attacker's own session
        if bearer != TOKEN:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/rest/basket/1":  # the attacker's own object (control)
            return httpx.Response(200, json={"data": {"UserId": 1}})
        if path == "/rest/basket/2":  # account B's object (BOLA)
            if self.bola_fixed:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"data": {"UserId": 2}})
        return httpx.Response(404, json={"error": "missing"})


@pytest.fixture
def memory() -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json")))
    for extra in (
        {"id": "ep-910", "url": ORDERS_URL, "method": "GET", "source": "har"},
        {"id": "ep-920", "url": DEBUG_URL, "method": "GET", "source": "crawl"},
    ):
        store.add_endpoint(Endpoint.model_validate(extra))
    return store


def session_for(memory: MemoryStore, guard, correlation, lab: ApiLab, **limits) -> Session:
    governor = LoopGovernor(memory, GovernorLimits(**limits) if limits else None)
    return Session(
        guard=guard,
        correlation=correlation,
        memory=memory,
        governor=governor,
        secrets=memory._store,
        transport=lab.transport,
    )


def ep(memory: MemoryStore, endpoint_id: str) -> Endpoint:
    return memory.endpoint(endpoint_id)


def bola_hypothesis(memory: MemoryStore) -> ObjectAccessHypothesis:
    return ObjectAccessHypothesis(
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        technique="bola.horizontal",
        login=LoginSpec(ep(memory, "ep-001"), CREDS, "$.authentication.token"),
        object_endpoint=ep(memory, "ep-003"),
        own_url=f"{HOST}/rest/basket/1",
        target_url=f"{HOST}/rest/basket/2",
        owner_path="$.data.UserId",
        own_value=1,
        vulnerability=BOLA_VULN,
    )


def jwt_hypothesis(memory: MemoryStore, tokens=None) -> JwtValidationHypothesis:
    return JwtValidationHypothesis(
        asset_id="a1",
        endpoint=ep(memory, "ep-910"),
        url=ORDERS_URL,
        forged_tokens=FORGED if tokens is None else tokens,
    )


def debug_hypothesis(memory: MemoryStore, markers=("systemProperties",)) -> DebugEndpointHypothesis:
    return DebugEndpointHypothesis(
        asset_id="d1", endpoint=ep(memory, "ep-920"), url=DEBUG_URL, markers=markers
    )


def drive(engine, memory, guard, correlation, lab: ApiLab, verify: ApiLab, **limits):
    return run_engine(
        engine,
        session_for(memory, guard, correlation, lab, **limits),
        verify_transport=verify.transport,
    )


# ---- the engine is a harness engine -------------------------------------------------------


def test_the_engine_satisfies_the_engine_protocol() -> None:
    assert isinstance(ApiMobileEngine(), Engine)
    assert ApiMobileEngine().name == "api-mobile"


# ---- BOLA: reuses M02-03 object-access and verifies through the gate ----------------------


def test_bola_verifies_and_promotes_as_a_cross_account_finding(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(bola=[bola_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert run.engine == "api-mobile" and run.stopped is None and run.rejected == ()
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert isinstance(finding, PocReplay) and finding.is_exportable
    assert finding.vulnerability.cwe == "CWE-639"
    assert finding.replay.result is ReplayResult.VULNERABLE
    assert finding.replay.verifier is Verifier.TWO_ACCOUNT
    assert engine.weaknesses == []


def test_bola_is_inconclusive_when_access_is_enforced(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(bola=[bola_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, ApiLab(bola_fixed=True), ApiLab(bola_fixed=True)
    )
    assert run.verified == ()


# ---- weak JWT validation: flagged, never a finding ----------------------------------------


def test_forged_tokens_accepted_are_flagged_as_weaknesses(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(jwt=[jwt_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, ApiLab(jwt_weak=True), ApiLab(jwt_weak=True))
    assert run.verified == () and run.rejected == ()  # nothing reaches the gate
    flagged = {w.technique for w in engine.weaknesses}
    assert flagged == {"jwt.alg_none", "jwt.tampered_sig"}
    assert all(w.severity == "high" and w.status == 200 for w in engine.weaknesses)


def test_a_malformed_token_is_not_flagged(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(jwt=[jwt_hypothesis(memory, tokens={"garbage": GARBAGE})])
    drive(engine, memory, guard, correlation, ApiLab(jwt_weak=True), ApiLab(jwt_weak=True))
    assert engine.weaknesses == []


def test_strong_token_validation_flags_nothing(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(jwt=[jwt_hypothesis(memory)])
    drive(engine, memory, guard, correlation, ApiLab(jwt_weak=False), ApiLab(jwt_weak=False))
    assert engine.weaknesses == []


def test_a_duplicate_jwt_probe_is_skipped(memory, guard, correlation) -> None:
    memory.record_attempt(
        ep(memory, "ep-910"),
        {"jwt": "alg_none", "url": ORDERS_URL},
        technique="jwt.alg_none",
        outcome=AttemptOutcome.FAILED,
    )
    engine = ApiMobileEngine(jwt=[jwt_hypothesis(memory, tokens={"alg_none": FORGED["alg_none"]})])
    drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert engine.weaknesses == []  # the only variant was a dedup skip


# ---- exposed debug endpoints: flagged, never a finding ------------------------------------


def test_an_exposed_debug_endpoint_is_flagged(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(debug=[debug_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert run.verified == ()
    assert len(engine.weaknesses) == 1
    weakness = engine.weaknesses[0]
    assert weakness.technique == "debug.exposed" and weakness.severity == "medium"
    assert "systemProperties" in weakness.detail


def test_a_hidden_debug_endpoint_is_not_flagged(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(debug=[debug_hypothesis(memory)])
    drive(
        engine, memory, guard, correlation, ApiLab(debug_exposed=False), ApiLab(debug_exposed=False)
    )
    assert engine.weaknesses == []


def test_a_debug_response_without_the_marker_is_not_flagged(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(debug=[debug_hypothesis(memory, markers=("NOT-PRESENT",))])
    drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert engine.weaknesses == []


def test_a_duplicate_debug_probe_is_skipped(memory, guard, correlation) -> None:
    memory.record_attempt(
        ep(memory, "ep-920"),
        {"debug": DEBUG_URL},
        technique="debug.exposed",
        outcome=AttemptOutcome.FAILED,
    )
    engine = ApiMobileEngine(debug=[debug_hypothesis(memory)])
    drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert engine.weaknesses == []


# ---- all three families together ----------------------------------------------------------


def test_all_three_families_run_in_one_engine(memory, guard, correlation) -> None:
    engine = ApiMobileEngine(
        bola=[bola_hypothesis(memory)],
        jwt=[jwt_hypothesis(memory)],
        debug=[debug_hypothesis(memory)],
    )
    run = drive(engine, memory, guard, correlation, ApiLab(), ApiLab())
    assert len(run.verified) == 1  # only BOLA is a finding
    assert run.verified[0].vulnerability.cwe == "CWE-639"
    flagged = {w.technique for w in engine.weaknesses}
    assert flagged == {"jwt.alg_none", "jwt.tampered_sig", "debug.exposed"}
    # the forged-token and debug probes are recorded as distinct attempts in memory
    techniques = {a.technique for a in memory.attempts()}
    assert {"auth.login", "bola.horizontal", "jwt.alg_none", "debug.exposed"} <= techniques


def test_a_bola_login_failure_is_handled(memory, guard, correlation) -> None:
    # a lab that never issues a token: the login step fails, BOLA proposes nothing, and the
    # JWT/debug probes (which do not log in) still run
    broken = ApiLab()
    broken._handle = lambda request: httpx.Response(500, json={"error": "down"})  # type: ignore[method-assign]
    broken.transport = httpx.MockTransport(broken._handle)
    engine = ApiMobileEngine(bola=[bola_hypothesis(memory)], debug=[debug_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, broken, ApiLab())
    assert run.verified == ()
    assert engine.weaknesses == []  # the debug surface was 500, not an exposed 200
