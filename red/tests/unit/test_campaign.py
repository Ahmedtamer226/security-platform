"""End-to-end campaign wiring (item 5), fully offline. A synthetic lab (WebLab) is the
target and a mock GRC receives the POST: hypotheses -> WebSessionEngine -> R1 gate ->
Finding+SARIF -> export guard -> API-03. Proves the chain and the audit trail without a
live target, a live GRC or any socket."""

from __future__ import annotations

import json

import httpx

from red_team.campaign import (
    CampaignResult,
    _build_engines,
    _export_one,
    engine_families,
    run_campaign,
)
from red_team.grc import FindingQueue, GrcClient, GrcSettings, submit_finding
from red_team.models.asm import AttackSurfaceMap
from red_team.orchestrator.audit import AuditLog
from red_team.orchestrator.engine import run_engine
from red_team.orchestrator.hypotheses import ProbeKit, plan_hypotheses
from red_team.orchestrator.memory import MemoryStore
from red_team.orchestrator.planner import AttackPlanner, OllamaSettings
from red_team.reporting.secrets import SecretStore
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json
from tests.unit.test_grc_api01_client import BASE, SCOPE, TOKEN, FakeClock
from tests.unit.test_orchestrator_hypotheses import make_asm
from tests.unit.test_orchestrator_web_session import HOST, MARK, WebLab, session_for
from tests.unit.test_replay_engine import StubProbe

ASSET = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"


def web_asm():
    """A tiny surface: a login endpoint and a reflecting GET /search?q (yields XSS)."""
    return make_asm(
        [
            {
                "id": "ep-001",
                "url": f"{HOST}/rest/user/login",
                "method": "POST",
                "source": "crawl",
            },
            {
                "id": "ep-002",
                "url": f"{HOST}/search",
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


def grc_201(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    return httpx.Response(
        201,
        json={
            "finding_id": body["finding_id"],
            "exercise_run_id": body["exercise_run_id"],
            "status": "accepted",
        },
    )


class Harness:
    """Collaborators for one campaign: memory, a scope guard, a mock GRC and the audit log."""

    def __init__(self, tmp_path, guard, correlation, grc_handler=grc_201) -> None:
        self.guard = guard
        self.correlation = correlation
        self.secrets = SecretStore()
        self.memory = MemoryStore(FIXTURE_EXERCISE_RUN_ID, self.secrets)
        self.memory.add_surface(web_asm())
        self.grc_requests: list[httpx.Request] = []
        self.grc = GrcClient(
            GrcSettings(BASE, TOKEN),
            scope=SCOPE,
            transport=httpx.MockTransport(self._record(grc_handler)),
            sleep=lambda _s: None,
            clock=FakeClock(),
        )
        self.queue = FindingQueue(tmp_path / "queue")
        self.audit = AuditLog(tmp_path / "audit" / "red.jsonl", echo=False)
        self.planner = AttackPlanner(
            OllamaSettings(enabled=False), usage_log=tmp_path / "llm-usage" / "red.jsonl"
        )

    def _record(self, handler):
        def wrapped(request: httpx.Request) -> httpx.Response:
            self.grc_requests.append(request)
            return handler(request)

        return wrapped

    def run_one(self, engine):
        session = session_for(self.memory, self.guard, self.correlation, WebLab())
        # the browser (M04-02) stubbed for DOM execution; the time-based candidate has no
        # timing probe here, so the gate leaves it unverified (never a finding) -- as intended
        return run_engine(
            engine,
            session,
            verify_transport=WebLab().transport,
            probe=StubProbe(),
        )

    def submit(self, data: bytes):
        return submit_finding(self.grc, self.queue, data)

    def run(self):
        # scope this e2e to the web family: no synthetic debug paths or forged-JWT probes
        # (those engines are covered in their own suites; here we prove the XSS -> POST chain).
        # control_url is a benign authed 200 the lab serves, as the XSS PoC's control step.
        kit = ProbeKit(
            marker=MARK,  # the lab's reflection canary, so the breakout probe reflects cleanly
            control_url=f"{HOST}/rest/products",
            debug_paths=(),
            forged_tokens={},
        )
        return run_campaign(
            web_asm(),
            asset_id=ASSET,
            exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
            run_one=self.run_one,
            submit=self.submit,
            secrets=self.secrets,
            planner=self.planner,
            audit=self.audit,
            kit=kit,
        )

    def audit_lines(self):
        path = self.audit._path
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_campaign_verifies_an_xss_and_posts_one_finding(tmp_path, guard, correlation) -> None:
    h = Harness(tmp_path, guard, correlation)
    result = h.run()

    assert result.posted == 1 and result.queued == 0 and result.rejected == 0
    assert len(result.verified) == 1 and result.verified[0].vulnerability.cwe == "CWE-79"
    assert result.plan_source == "fallback"  # the LLM is disabled offline
    # the mock GRC received exactly one API-03 POST, a valid Finding with a SARIF log
    posts = [r for r in h.grc_requests if r.method == "POST"]
    assert len(posts) == 1
    posted = json.loads(posts[0].content)
    assert posted["schema_version"] == "1.0" and posted["cwe"] == "CWE-79"
    assert posted["sarif"]["runs"][0]["results"][0]["ruleId"] == "CWE-79"


def test_the_campaign_records_the_weaknesses_it_found(tmp_path, guard, correlation) -> None:
    result = Harness(tmp_path, guard, correlation).run()
    techniques = {w.technique for w in result.weaknesses}
    # error-SQLi and clickjacking are weaknesses (pending ADR-005), never exported as findings
    assert {"sqli.error_based", "clickjacking.framable"} <= techniques


def test_the_audit_trail_covers_the_run(tmp_path, guard, correlation) -> None:
    h = Harness(tmp_path, guard, correlation)
    h.run()
    actions = [line["action"] for line in h.audit_lines()]
    assert actions[0] == "campaign.start" and actions[-1] == "campaign.end"
    assert "engine.run" in actions and "finding.post" in actions
    post = next(line for line in h.audit_lines() if line["action"] == "finding.post")
    assert post["result"] == "accepted" and post["exercise_run_id"] == FIXTURE_EXERCISE_RUN_ID


def test_an_unavailable_grc_queues_the_finding(tmp_path, guard, correlation) -> None:
    h = Harness(tmp_path, guard, correlation, grc_handler=lambda _r: httpx.Response(503))
    result = h.run()
    assert result.posted == 0 and result.queued == 1
    assert len(h.queue.pending()) == 1  # kept on disk for a later flush
    assert any(line["result"] == "queued" for line in h.audit_lines())


def test_a_rejected_finding_is_counted_not_queued(tmp_path, guard, correlation) -> None:
    reject = lambda _r: httpx.Response(422, json={"error": {"code": "schema_invalid"}})  # noqa: E731
    h = Harness(tmp_path, guard, correlation, grc_handler=reject)
    result = h.run()
    assert result.rejected == 1 and result.queued == 0 and result.posted == 0
    assert h.queue.pending() == []
    assert any(line["result"] == "rejected" for line in h.audit_lines())


def test_build_engines_covers_every_family() -> None:
    asm = AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json"))
    plan = plan_hypotheses(asm, ASSET)
    families = engine_families(plan)
    assert families == ["business_logic", "web_session", "api_mobile", "llm"]
    engines = dict(_build_engines(plan))
    assert [engines[f].name for f in families] == [
        "business-logic",
        "web-session",
        "api-mobile",
        "llm",
    ]


def test_export_one_records_a_build_error_without_submitting(tmp_path) -> None:
    result = CampaignResult(asset_id=ASSET, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    audit = AuditLog(tmp_path / "audit" / "red.jsonl", echo=False)
    calls: list[bytes] = []

    # a non-PocReplay makes build_finding raise TypeError: the campaign records it and moves on
    _export_one(object(), SecretStore(), calls.append, audit, FIXTURE_EXERCISE_RUN_ID, result)

    assert result.errors == 1 and result.posted == 0 and calls == []
    line = json.loads((tmp_path / "audit" / "red.jsonl").read_text().splitlines()[0])
    assert line["action"] == "finding.build" and line["result"] == "error"


def test_the_campaign_feeds_engine_chain_links_into_the_chain_stage(
    tmp_path, guard, correlation, monkeypatch
) -> None:
    """M03-03 wiring: an engine that emits capability-annotated ``chain_links`` (an auth-bypass
    entry weakness that yields the session + a BAC weakness that consumes it) has them gathered
    by the campaign, composed into one depth-2 interacting chain, and handed to the live
    chain verifier -- the path that lets the campaign discover a genuine >=2-weakness chain."""
    from dataclasses import dataclass

    import red_team.campaign as campaign_mod
    from red_team.models.poc import ReplayResult
    from red_team.orchestrator.engine import EngineRun
    from tests.unit.test_chain_stage import _bac_link, _sqli_login_link

    class FakeEngine:
        name = "fake"
        weaknesses: list = []  # noqa: RUF012
        chain_links = [_sqli_login_link(), _bac_link()]  # noqa: RUF012

    monkeypatch.setattr(
        campaign_mod, "_build_engines", lambda plan: [("web_session", FakeEngine())]
    )

    def run_one(_engine):
        return EngineRun("fake", (), (), None, 0, 0, 0)

    @dataclass
    class _O:
        result: ReplayResult

    seen: list = []

    def verify_chain(candidate):
        seen.append(candidate)
        return _O(ReplayResult.INCONCLUSIVE)  # composed + reached verify, but never promoted

    h = Harness(tmp_path, guard, correlation)
    result = run_campaign(
        web_asm(),
        asset_id=ASSET,
        exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
        run_one=run_one,
        submit=h.submit,
        secrets=h.secrets,
        planner=h.planner,
        audit=h.audit,
        kit=ProbeKit(
            marker=MARK, control_url=f"{HOST}/rest/products", debug_paths=(), forged_tokens={}
        ),
        verify_chain=verify_chain,
    )

    assert len(seen) == 1  # the two engine links composed into exactly one chain
    data = seen[0].model_dump()
    assert len(data["steps"]) == 2  # auth-bypass s1 (no legit login) + BAC s2
    assert data["steps"][0]["step_id"] == "s1" and data["auth"]["login_step"] == "s1"
    assert data["evidence"]["type"] == "cross_account"  # terminal weakness's representable evidence
    # INCONCLUSIVE outcome: nothing promoted, so no chain finding and no extra GRC POST
    assert result.chains == 0 and result.chains_skipped >= 1
    assert result.posted == 0
    stage = [ln for ln in h.audit_lines() if ln["action"] == "chain.stage"]
    assert stage and stage[0]["engine_links"] == 2
