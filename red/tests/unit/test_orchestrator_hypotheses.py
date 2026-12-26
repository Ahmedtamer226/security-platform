"""M02-01 hypothesis generation: the four adapters turn an ASM + ranked asset into the
engines' Hypothesis objects. Offline, against the shared asm_sample fixture and the api01
asset profiles. One end-to-end test feeds a generated IDOR hypothesis through the real
business-logic engine + gate to prove the output is engine-usable, not just well-shaped.
"""

from __future__ import annotations

from typing import Any

import pytest

from red_team.models.asm import AttackSurfaceMap
from red_team.models.poc import PocReplay, ReplayResult, Verifier
from red_team.orchestrator.api_mobile import (
    DebugEndpointHypothesis,
    JwtValidationHypothesis,
)
from red_team.orchestrator.business_logic import (
    BusinessLogicEngine,
    ObjectAccessHypothesis,
    RuleBypassHypothesis,
)
from red_team.orchestrator.engine import run_engine
from red_team.orchestrator.governor import GovernorLimits, LoopGovernor
from red_team.orchestrator.hypotheses import (
    HypothesisPlan,
    ProbeKit,
    api_mobile_hypotheses,
    business_logic_hypotheses,
    llm_hypotheses,
    plan_hypotheses,
    web_session_hypotheses,
)
from red_team.orchestrator.llm import InsecureOutputHypothesis, LlmLeakHypothesis
from red_team.orchestrator.memory import MemoryStore
from red_team.orchestrator.web_session import (
    BlindSqliTimingHypothesis,
    HeaderExposureHypothesis,
    ReflectedXssHypothesis,
    SqliErrorHypothesis,
    SsrfHypothesis,
)
from red_team.recon.targets import AssetProfile, parse_asset_profiles
from red_team.reporting.secrets import SecretStore
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, RED_FIXTURE_DIR, load_json
from tests.unit.test_orchestrator_business_logic import BizLab

JUICE_ASSET_ID = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"


def test_every_catalog_cvss_score_matches_its_vector() -> None:
    """Each VulnInfo's score must equal its vector's CVSS 3.1 base, or the Finding model
    refuses it at export (a latent bug until an SSRF PoC first reached build_finding)."""
    from red_team.models.cvss31 import score_matches
    from red_team.orchestrator import hypotheses as cat

    vulns = [value for name, value in vars(cat).items() if name.endswith("_VULN")]
    assert vulns, "no VulnInfo catalog entries found"
    for vuln in vulns:
        assert score_matches(vuln.cvss_vector, vuln.cvss_score), (
            f"{vuln.name}: score {vuln.cvss_score} != base of {vuln.cvss_vector}"
        )


@pytest.fixture
def asm() -> AttackSurfaceMap:
    return AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json"))


@pytest.fixture
def asset() -> AssetProfile:
    assets = parse_asset_profiles(load_json(RED_FIXTURE_DIR / "api01_assets.json"))
    return next(a for a in assets if a.hostname == "juice-shop.lab")


def make_asm(
    endpoints: list[dict[str, Any]], *, session: dict[str, Any] | None
) -> AttackSurfaceMap:
    return AttackSurfaceMap.model_validate(
        {
            "asm_version": "1.0",
            "exercise_run_id": FIXTURE_EXERCISE_RUN_ID,
            "target": "http://juice-shop.lab:3000",
            "in_scope": True,
            "generated_at": "2026-12-15T00:00:00Z",
            "endpoints": endpoints,
            "forms": [],
            "cookies": [],
            "session": session,
            "sources_used": sorted({e["source"] for e in endpoints}) or ["crawl"],
        }
    )


# ---- business logic -----------------------------------------------------------------------


def test_business_logic_maps_object_and_tamper_endpoints(asm, asset) -> None:
    out = business_logic_hypotheses(asm, str(asset.asset_id), ProbeKit())
    idor = [h for h in out if isinstance(h, ObjectAccessHypothesis)]
    tamper = [h for h in out if isinstance(h, RuleBypassHypothesis)]
    assert len(idor) == 1
    assert idor[0].technique == "idor.horizontal"
    assert idor[0].object_endpoint.id == "ep-003"
    assert idor[0].own_url.endswith("/rest/basket/1")
    assert idor[0].target_url.endswith("/rest/basket/2")
    assert idor[0].owner_path == "$.data.UserId" and idor[0].own_value == 1
    assert idor[0].asset_id == JUICE_ASSET_ID
    assert {h.action_endpoint.id for h in tamper} == {
        "ep-004",
        "ep-005",
    }  # authed POSTs with a body
    assert all(h.attack_body["price"] == 0 for h in tamper)


def test_business_logic_needs_a_session(asset) -> None:
    no_session = make_asm(
        [
            {
                "id": "ep-003",
                "url": "http://juice-shop.lab:3000/x/{id}",
                "method": "GET",
                "source": "crawl",
                "auth_required": True,
                "params": [{"name": "id", "location": "path", "type": "integer"}],
            }
        ],
        session=None,
    )
    assert business_logic_hypotheses(no_session, asset, ProbeKit()) == []


def test_tamper_is_skipped_when_the_kit_has_no_tamper_fields(asm, asset) -> None:
    out = business_logic_hypotheses(asm, str(asset.asset_id), ProbeKit(tamper_fields={}))
    assert all(isinstance(h, ObjectAccessHypothesis) for h in out)


def test_a_session_without_a_login_endpoint_yields_no_login(asset) -> None:
    # a JWT session is declared but no login endpoint is known: no object/tamper hypotheses
    headless = make_asm(
        [
            {
                "id": "ep-003",
                "url": "http://juice-shop.lab:3000/rest/basket/{id}",
                "method": "GET",
                "source": "crawl",
                "auth_required": True,
                "params": [{"name": "id", "location": "path", "type": "integer"}],
            }
        ],
        session={
            "auth_type": "jwt",
            "login_endpoint": None,
            "token_location": "header:Authorization",
        },
    )
    assert business_logic_hypotheses(headless, asset, ProbeKit()) == []


# ---- web & session ------------------------------------------------------------------------


def test_web_session_maps_reflection_and_header_checks(asm, asset) -> None:
    out = web_session_hypotheses(asm, str(asset.asset_id), ProbeKit())
    xss = [h for h in out if isinstance(h, ReflectedXssHypothesis)]
    sqli = [h for h in out if isinstance(h, SqliErrorHypothesis)]
    header = [h for h in out if isinstance(h, HeaderExposureHypothesis)]
    assert len(xss) == 1 and xss[0].param == "q" and xss[0].endpoint.id == "ep-002"
    assert xss[0].base_url.endswith("/search") and xss[0].marker == ProbeKit().marker
    assert len(sqli) == 1 and sqli[0].param == "q" and sqli[0].breaking_value == "'"
    assert len(header) == 1 and header[0].url == asm.target


def test_web_session_without_a_session_still_probes_sqli_and_headers(asset) -> None:
    anon = make_asm(
        [
            {
                "id": "ep-002",
                "url": "http://juice-shop.lab:3000/search",
                "method": "GET",
                "source": "crawl",
                "params": [{"name": "q", "location": "query", "type": "string"}],
            }
        ],
        session=None,
    )
    out = web_session_hypotheses(anon, asset, ProbeKit())
    assert not any(isinstance(h, ReflectedXssHypothesis) for h in out)  # XSS needs a login
    assert any(isinstance(h, SqliErrorHypothesis) and h.login is None for h in out)
    assert any(isinstance(h, HeaderExposureHypothesis) for h in out)


def test_web_session_generates_timing_sqli_for_an_authed_query_param(asm, asset) -> None:
    out = web_session_hypotheses(asm, str(asset.asset_id), ProbeKit())
    timing = [h for h in out if isinstance(h, BlindSqliTimingHypothesis)]
    assert len(timing) == 1
    assert timing[0].param == "q" and timing[0].delay_payload == ProbeKit().sql_delay_payload
    assert timing[0].vulnerability.cwe == "CWE-89"


def test_web_session_generates_ssrf_only_for_a_url_shaped_param(asset) -> None:
    lab = make_asm(
        [
            {
                "id": "ep-001",
                "url": "http://juice-shop.lab:3000/rest/user/login",
                "method": "POST",
                "source": "crawl",
            },
            {
                "id": "ep-900",
                "url": "http://juice-shop.lab:3000/fetch",
                "method": "GET",
                "source": "crawl",
                "params": [{"name": "url", "location": "query", "type": "string"}],
            },
            {
                "id": "ep-901",
                "url": "http://juice-shop.lab:3000/search",
                "method": "GET",
                "source": "crawl",
                "params": [{"name": "q", "location": "query", "type": "string"}],
            },
        ],
        session={
            "auth_type": "jwt",
            "login_endpoint": "ep-001",
            "token_location": "header:Authorization",
        },
    )
    out = web_session_hypotheses(lab, str(asset), ProbeKit())
    ssrf = [h for h in out if isinstance(h, SsrfHypothesis)]
    assert len(ssrf) == 1  # only the /fetch?url sink, not /search?q
    assert ssrf[0].param == "url" and ssrf[0].endpoint.id == "ep-900"
    assert ".oob-listener.lab:8080/" in ssrf[0].oob_url and ssrf[0].vulnerability.cwe == "CWE-918"


def test_web_session_without_a_login_skips_ssrf_and_timing(asset) -> None:
    anon = make_asm(
        [
            {
                "id": "ep-900",
                "url": "http://juice-shop.lab:3000/fetch",
                "method": "GET",
                "source": "crawl",
                "params": [{"name": "url", "location": "query", "type": "string"}],
            }
        ],
        session=None,
    )
    out = web_session_hypotheses(anon, asset, ProbeKit())
    assert not any(isinstance(h, SsrfHypothesis | BlindSqliTimingHypothesis) for h in out)
    assert any(isinstance(h, SqliErrorHypothesis) for h in out)  # error-SQLi still runs anon


def test_web_session_with_no_endpoints_emits_nothing(asset) -> None:
    empty = make_asm([], session=None)
    assert web_session_hypotheses(empty, asset, ProbeKit()) == []


# ---- api & mobile -------------------------------------------------------------------------


def test_api_mobile_maps_jwt_and_debug_and_bola(asset) -> None:
    api = make_asm(
        [
            {
                "id": "ep-001",
                "url": "http://juice-shop.lab:3000/rest/user/login",
                "method": "POST",
                "source": "har",
                "params": [{"name": "email", "location": "body", "type": "string"}],
            },
            {
                "id": "ep-010",
                "url": "http://juice-shop.lab:3000/api/orders/{oid}",
                "method": "GET",
                "source": "har",
                "auth_required": True,
                "params": [{"name": "oid", "location": "path", "type": "integer"}],
            },
        ],
        session={
            "auth_type": "jwt",
            "login_endpoint": "ep-001",
            "token_location": "header:Authorization",
        },
    )
    out = api_mobile_hypotheses(api, asset, ProbeKit())
    bola = [h for h in out if isinstance(h, ObjectAccessHypothesis)]
    jwt = [h for h in out if isinstance(h, JwtValidationHypothesis)]
    debug = [h for h in out if isinstance(h, DebugEndpointHypothesis)]
    assert len(bola) == 1 and bola[0].technique == "bola.horizontal"
    assert bola[0].object_endpoint.id == "ep-010" and bola[0].target_url.endswith("/api/orders/2")
    assert len(jwt) == 1 and set(jwt[0].forged_tokens) == {"alg_none", "tampered_sig"}
    assert jwt[0].url.endswith("/api/orders/1")  # path param concretised to own_id
    assert [h.url for h in debug] == [
        "http://juice-shop.lab:3000" + p for p in ProbeKit().debug_paths
    ]


def test_api_mobile_on_asm_sample_has_no_bola_but_jwt_and_debug(asm, asset) -> None:
    out = api_mobile_hypotheses(asm, str(asset.asset_id), ProbeKit())
    assert not any(isinstance(h, ObjectAccessHypothesis) for h in out)  # no /api object GET
    assert any(isinstance(h, JwtValidationHypothesis) for h in out)
    assert sum(isinstance(h, DebugEndpointHypothesis) for h in out) == len(ProbeKit().debug_paths)


def test_api_mobile_skips_jwt_without_a_jwt_session(asset) -> None:
    cookie_session = make_asm(
        [
            {
                "id": "ep-001",
                "url": "http://juice-shop.lab:3000/login",
                "method": "POST",
                "source": "har",
                "auth_required": True,
                "params": [{"name": "u", "location": "body", "type": "string"}],
            }
        ],
        session={"auth_type": "cookie", "login_endpoint": "ep-001", "token_location": None},
    )
    out = api_mobile_hypotheses(cookie_session, asset, ProbeKit())
    assert not any(isinstance(h, JwtValidationHypothesis) for h in out)


def test_api_mobile_without_forged_tokens_skips_jwt(asm, asset) -> None:
    out = api_mobile_hypotheses(asm, str(asset.asset_id), ProbeKit(forged_tokens={}))
    assert not any(isinstance(h, JwtValidationHypothesis) for h in out)


# ---- llm ----------------------------------------------------------------------------------


def test_llm_maps_the_chatbot_endpoint(asm, asset) -> None:
    out = llm_hypotheses(asm, str(asset.asset_id), ProbeKit())
    leaks = [h for h in out if isinstance(h, LlmLeakHypothesis)]
    outputs = [h for h in out if isinstance(h, InsecureOutputHypothesis)]
    assert {h.technique for h in leaks} == {
        "prompt_injection",
        "system_prompt_leak",
        "indirect_injection",
    }
    assert all(h.chat_endpoint.id == "ep-005" and h.message_field == "query" for h in leaks)
    assert all(h.canary == ProbeKit().llm_canary for h in leaks)
    # the indirect probe keeps the user message benign and carries the attack in the untrusted
    # document body field; the direct probes send no extra body.
    indirect = next(h for h in leaks if h.technique == "indirect_injection")
    assert indirect.extra_body == {ProbeKit().llm_document_field: ProbeKit().llm_indirect_document}
    assert all(h.extra_body == {} for h in leaks if h.technique != "indirect_injection")
    # the control baseline is the chat endpoint itself (GET /chat), never the site root.
    assert all(h.control_url == h.chat_url for h in leaks)
    assert len(outputs) == 1 and outputs[0].message_field == "query"


def test_llm_ignores_a_chat_endpoint_with_no_body(asset) -> None:
    get_chat = make_asm(
        [
            {
                "id": "ep-005",
                "url": "http://juice-shop.lab:3000/rest/chatbot/respond",
                "method": "GET",
                "source": "crawl",
                "params": [{"name": "q", "location": "query", "type": "string"}],
            }
        ],
        session=None,
    )
    assert llm_hypotheses(get_chat, asset, ProbeKit()) == []


# ---- the whole plan -----------------------------------------------------------------------


def test_plan_bundles_every_family_with_the_default_kit(asm, asset) -> None:
    plan = plan_hypotheses(asm, str(asset.asset_id))
    assert isinstance(plan, HypothesisPlan)
    # web_session: XSS + time-based SQLi + boolean-blind SQLi + error-SQLi on /search?q,
    # plus one header check and one session-fixation check (ADR-005 s5/s6)
    assert len(plan.business_logic) == 3 and len(plan.web_session) == 6
    # llm: direct injection + system-prompt leak + indirect injection + 1 insecure-output (M02-04)
    assert len(plan.llm) == 4 and len(plan.api_mobile) == 5  # 1 jwt + 4 debug


# ---- end-to-end: a generated hypothesis actually verifies ---------------------------------


def test_a_generated_idor_hypothesis_verifies_through_the_gate(
    asm, asset, guard, correlation
) -> None:
    [idor] = [
        h
        for h in business_logic_hypotheses(asm, str(asset.asset_id), ProbeKit())
        if isinstance(h, ObjectAccessHypothesis)
    ]
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(asm)
    from red_team.orchestrator.engine import Session

    session = Session(
        guard=guard,
        correlation=correlation,
        memory=store,
        governor=LoopGovernor(store, GovernorLimits()),
        secrets=store._store,
        transport=BizLab().transport,
    )
    run = run_engine(BusinessLogicEngine([idor]), session, verify_transport=BizLab().transport)
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert isinstance(finding, PocReplay) and finding.vulnerability.cwe == "CWE-639"
    assert finding.replay.result is ReplayResult.VULNERABLE
    assert finding.replay.verifier is Verifier.TWO_ACCOUNT


def test_probe_kit_repr_omits_credentials() -> None:
    kit = ProbeKit(credentials={"password": "private-test-marker"})
    assert "private-test-marker" not in repr(kit)
