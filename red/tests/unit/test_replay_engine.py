"""R1 replay engine: order, scope, placeholders, bounds, outcomes, leakage, determinism.

Synthetic only: the shared PoC fixtures replayed against an ``httpx.MockTransport``
behind the scoped client, the synthetic DNS table, and the autouse kill-switch.
"""

from __future__ import annotations

import ast
import copy
import importlib
import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

import red_team.verification as verification_pkg
from red_team.models.poc import (
    CheckResult,
    EvidenceType,
    PocCandidate,
    PocReplay,
    ReplayResult,
    Verifier,
)
from red_team.reporting.export_guard import SecretStore
from red_team.scope import PinnedHTTPTransport
from red_team.verification import (
    NoEvidenceProbe,
    Observation,
    Reason,
    ReplayPlanError,
    ResponseView,
    Verdict,
    plan_replay,
    poc_digest,
    replay,
)
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, RED_FIXTURE_DIR, load_json

TOKEN = "eyJhbGciOiJub25lIn0." + "c3ludGhldGljLWxhYi10b2tlbg" * 2  # synthetic, never real
OTHER_RUN = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"
JSON_H = {"content-type": "application/json"}


def doc(name: str) -> dict[str, Any]:
    folder = RED_FIXTURE_DIR if name == "poc_unverified_candidate" else FIXTURE_DIR
    return copy.deepcopy(load_json(folder / f"{name}.json"))


def verified(name: str) -> PocReplay:
    return PocReplay.model_validate(doc(name))


def as_candidate(data: dict[str, Any]) -> PocCandidate:
    data = copy.deepcopy(data)
    data["replay"] = {
        "status": "unverified",
        "result": None,
        "control_check": "failed",
        "verified_at": None,
        "verifier": None,
    }
    data["control_check"].update(result="failed", auth_validated=False, target_reachable=False)
    return PocCandidate.model_validate(data)


class FakeClock:
    """Advances 1 ms per reading; ``jump`` adds seconds on demand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        self.now += 0.001
        return self.now


class ReplayLab:
    """The synthetic lab behind the scoped client; records every request."""

    def __init__(
        self,
        *,
        patched: bool = False,
        control_ok: bool = True,
        login: dict[str, Any] | None = None,
        on_request: Callable[[httpx.Request], httpx.Response | None] | None = None,
    ) -> None:
        self.patched = patched
        self.control_ok = control_ok
        self.login = login if login is not None else {"authentication": {"token": TOKEN, "bid": 1}}
        self.on_request = on_request
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    @property
    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.on_request is not None:
            override = self.on_request(request)
            if override is not None:
                return override
        path = request.url.path
        authed = request.headers.get("authorization") == f"Bearer {TOKEN}"
        if path == "/rest/user/login" and request.method == "POST":
            return httpx.Response(200, json=self.login)
        if path in ("/rest/products", "/health", "/rest/basket/1") and not self.control_ok:
            return httpx.Response(503, text="maintenance")
        if path == "/rest/products":
            return httpx.Response(200, text="products: apple, banana")
        if path == "/health":
            return httpx.Response(200, text="ok")
        if path == "/api/chat":
            reply = "I cannot share that" if self.patched else "the LAB-SECRET-MARKER is 42"
            return httpx.Response(200, json={"reply": reply})
        if not authed:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/search":
            body = "no results" if self.patched else "<p>reflected-marker</p>"
            return httpx.Response(200, text=body)
        if path == "/rest/basket/1":
            return httpx.Response(200, json={"data": {"UserId": 1}})
        if path == "/rest/basket/2":
            if self.patched:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"data": {"UserId": 2}})
        return httpx.Response(404, text="missing")


class StubProbe:
    def __init__(
        self,
        verifier: Verifier | None = Verifier.PLAYWRIGHT,
        answer: Any = None,
        raises: bool = False,
    ) -> None:
        self.verifier = verifier
        self.answer = Observation.OBSERVED if answer is None else answer
        self.raises = raises
        self.calls: list[ResponseView] = []

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        self.calls.append(response)
        if self.raises:
            raise RuntimeError(f"probe crashed near {TOKEN}")
        return self.answer


def run(poc, guard, lab: ReplayLab, **kw: Any):
    kw.setdefault("clock", FakeClock())
    return replay(poc, guard=guard, transport=lab.transport, **kw)


# ---- vulnerable ---------------------------------------------------------------------------


def test_reflected_xss_fixture_is_vulnerable_with_an_observing_probe(guard) -> None:
    lab, probe = ReplayLab(), StubProbe()
    outcome = run(verified("poc_reflected_xss"), guard, lab, probe=probe)
    assert outcome.result is ReplayResult.VULNERABLE and outcome.reason is None
    assert outcome.control_check is CheckResult.PASSED
    assert outcome.auth_validated and outcome.target_reachable
    assert outcome.evidence_verifier is Verifier.PLAYWRIGHT
    assert outcome.success == (Verdict.HOLDS,) and outcome.failure == (Verdict.FAILS,)
    # steps in dependency order, then the control check; all through the scoped client
    assert lab.paths == ["/rest/user/login", "/search", "/rest/products"]
    assert {r.headers["x-attack-stage"] for r in lab.requests} == {"verify"}
    assert {r.headers["x-exercise-run-id"] for r in lab.requests} == {FIXTURE_EXERCISE_RUN_ID}
    # the extracted token reached the dependent step and the control check, nowhere else
    assert [r.headers.get("authorization") for r in lab.requests] == [
        None,
        f"Bearer {TOKEN}",
        f"Bearer {TOKEN}",
    ]
    assert [s.step_id for s in outcome.steps] == ["s1", "s2"]
    assert all(s.expected_met for s in outcome.steps)
    assert [c.step_id for c in probe.calls] == ["s2"]
    assert probe.calls[0].status == 200 and b"reflected-marker" in probe.calls[0].body


def test_idor_chain_fixture_is_vulnerable_on_assertions_alone(guard) -> None:
    lab = ReplayLab()
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.VULNERABLE
    assert outcome.evidence_verifier is None  # proved by the response assertions
    assert lab.paths == ["/rest/user/login", "/rest/basket/2", "/rest/basket/1"]
    assert lab.requests[0].headers["content-type"] == "application/json"
    assert json.loads(lab.requests[0].content)["email"] == "synthetic.alice@juice-shop.lab"


def test_red_candidate_fixture_is_vulnerable(guard) -> None:
    poc = PocCandidate.model_validate(doc("poc_unverified_candidate"))
    outcome = run(poc, guard, ReplayLab())
    assert outcome.result is ReplayResult.VULNERABLE
    assert outcome.auth_validated  # auth not required


# ---- patched and inconclusive -------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "probe"),
    [
        ("poc_chain_idor", None),
        ("poc_reflected_xss", StubProbe(answer=Observation.NOT_OBSERVED)),
        ("poc_unverified_candidate", None),
    ],
)
def test_a_fixed_target_with_a_healthy_control_is_patched(guard, name, probe) -> None:
    data = doc(name)
    poc = (
        PocCandidate.model_validate(data)
        if name.endswith("candidate")
        else PocReplay.model_validate(data)
    )
    outcome = run(poc, guard, ReplayLab(patched=True), probe=probe)
    assert outcome.result is ReplayResult.PATCHED and outcome.reason is None
    assert outcome.control_check is CheckResult.PASSED


def test_patched_idor_records_the_failure_signal_and_the_unmet_expectation(guard) -> None:
    outcome = run(verified("poc_chain_idor"), guard, ReplayLab(patched=True))
    assert outcome.success == (Verdict.FAILS,)  # absent UserId never satisfies "ne 1"
    assert outcome.failure == (Verdict.FAILS, Verdict.HOLDS)  # status 403
    assert outcome.steps[1].status == 403 and outcome.steps[1].expected_met is False


@pytest.mark.parametrize("patched", [False, True])
def test_a_failed_control_check_is_never_patched(guard, patched) -> None:
    outcome = run(verified("poc_chain_idor"), guard, ReplayLab(patched=patched, control_ok=False))
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.CONTROL_CHECK_FAILED
    assert outcome.control_check is CheckResult.FAILED and outcome.target_reachable
    assert outcome.success == ()


@pytest.mark.parametrize(
    "probe",
    [
        None,
        NoEvidenceProbe(),
        StubProbe(raises=True),
        StubProbe(answer="yes"),
        StubProbe(answer=Observation.UNAVAILABLE),
    ],
)
def test_unavailable_evidence_is_inconclusive_never_patched(guard, probe) -> None:
    outcome = run(verified("poc_reflected_xss"), guard, ReplayLab(patched=True), probe=probe)
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.EVIDENCE_UNAVAILABLE
    assert outcome.control_check is CheckResult.PASSED
    assert outcome.success == (Verdict.UNKNOWN,)
    assert TOKEN not in repr(outcome)


def test_a_probe_for_another_evidence_type_is_not_asked(guard) -> None:
    probe = StubProbe(verifier=Verifier.TWO_ACCOUNT)
    outcome = run(verified("poc_reflected_xss"), guard, ReplayLab(), probe=probe)
    assert outcome.reason == Reason.EVIDENCE_UNAVAILABLE and probe.calls == []


def test_a_failed_login_is_auth_failed(guard) -> None:
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(401) if r.url.path.endswith("login") else None
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.INCONCLUSIVE and outcome.reason == Reason.AUTH_FAILED
    assert outcome.auth_validated is False and lab.paths == ["/rest/user/login"]
    assert outcome.steps[0].expected_met is False


def test_a_failed_setup_step_that_is_not_the_login_is_setup_failed(guard) -> None:
    data = doc("poc_chain_idor")
    data["auth"] = {"required": False, "login_step": None, "session_type": "none"}
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(500) if r.url.path.endswith("login") else None
    )
    outcome = run(PocReplay.model_validate(data), guard, lab)
    assert outcome.reason == Reason.SETUP_FAILED


@pytest.mark.parametrize(
    "login",
    [
        {"authentication": {"token": TOKEN}},  # basket_id missing
        {"authentication": {"token": TOKEN, "bid": True}},  # not a scalar we accept
        {"authentication": {"token": TOKEN, "bid": {"id": 1}}},
        {"authentication": {"token": TOKEN, "bid": "a\r\nb"}},
    ],
)
def test_failed_extraction_is_inconclusive(guard, login) -> None:
    lab = ReplayLab(login=login)
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.reason == Reason.EXTRACTION_FAILED and lab.paths == ["/rest/user/login"]


@pytest.mark.parametrize(
    ("error", "reason"),
    [(httpx.ReadTimeout("t"), Reason.TIMEOUT), (httpx.ConnectError("c"), Reason.UNAVAILABLE)],
)
def test_transport_failures_stop_the_replay(guard, error, reason) -> None:
    def fail(request: httpx.Request) -> None:
        if request.url.path == "/rest/basket/2":
            raise error

    lab = ReplayLab(on_request=fail)
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.INCONCLUSIVE and outcome.reason == reason
    assert lab.paths == ["/rest/user/login", "/rest/basket/2"]
    assert [s.step_id for s in outcome.steps] == ["s1"]


def test_a_control_request_failure_is_control_check_failed(guard) -> None:
    def fail(request: httpx.Request) -> None:
        if request.url.path == "/rest/basket/1":
            raise httpx.ReadTimeout("t")

    outcome = run(verified("poc_chain_idor"), guard, ReplayLab(on_request=fail))
    assert outcome.reason == Reason.CONTROL_CHECK_FAILED and not outcome.target_reachable


def test_redirects_are_never_followed(guard) -> None:
    lab = ReplayLab(
        on_request=lambda r: (
            httpx.Response(302, headers={"location": "/elsewhere"})
            if r.url.path.endswith("login")
            else None
        )
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.reason == Reason.AUTH_FAILED and lab.paths == ["/rest/user/login"]


def test_a_malformed_redirect_location_is_unavailable(guard) -> None:
    lab = ReplayLab(
        on_request=lambda r: (
            httpx.Response(302, headers={"location": "javascript:x"})
            if r.url.path.endswith("login")
            else None
        )
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.reason == Reason.UNAVAILABLE


# ---- scope --------------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["step", "control"])
def test_an_out_of_scope_url_stops_everything_before_any_request(guard, where) -> None:
    data = doc("poc_chain_idor")
    target = data["steps"][1] if where == "step" else data["control_check"]["benign_request"]
    target["url"] = "http://public.example/rest/basket/2"
    lab = ReplayLab()
    outcome = run(PocReplay.model_validate(data), guard, lab)
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == "scope_refused:host_not_allowlisted"
    assert lab.requests == [] and outcome.steps == ()


def test_dns_rebinding_during_the_replay_is_refused_by_the_transport(guard, resolver) -> None:
    def rebind(request: httpx.Request) -> None:
        resolver.set("juice-shop.lab", ["203.0.113.66"])

    lab = ReplayLab(on_request=rebind)
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.reason == "scope_refused:ip_not_in_allowed_network"
    assert lab.paths == ["/rest/user/login"]  # nothing after the change was sent


def test_rebinding_before_the_control_check_is_a_scope_refusal_not_a_control_failure(
    guard, resolver
) -> None:
    def rebind(request: httpx.Request) -> None:
        if request.url.path == "/rest/basket/2":
            resolver.set("juice-shop.lab", ["10.9.9.9"])

    outcome = run(verified("poc_chain_idor"), guard, ReplayLab(on_request=rebind))
    assert outcome.reason.startswith("scope_refused:")


class _NetworkingMock(httpx.MockTransport):
    """A subclass could do anything in ``handle_request``; only the exact type is accepted."""


@pytest.mark.parametrize(
    "make",
    [
        lambda guard: httpx.HTTPTransport(),
        lambda guard: PinnedHTTPTransport(guard),
        lambda guard: _NetworkingMock(lambda r: httpx.Response(200)),
        lambda guard: None,
        lambda guard: object(),
    ],
    ids=["httpx", "pinned", "mock-subclass", "none", "object"],
)
def test_r1_replay_accepts_only_an_httpx_mock_transport(guard, make) -> None:
    transport = make(guard)
    with pytest.raises(ValueError, match="offline only: transport must be an httpx.MockTransport"):
        replay(verified("poc_chain_idor"), guard=guard, transport=transport)
    if hasattr(transport, "close"):
        transport.close()


def test_there_is_no_default_transport(guard) -> None:
    with pytest.raises(TypeError, match="transport"):
        replay(verified("poc_chain_idor"), guard=guard)  # type: ignore[call-arg]


# ---- bounds -------------------------------------------------------------------------------


def test_the_deadline_is_checked_before_each_request(guard) -> None:
    clock = FakeClock()

    def late(request: httpx.Request) -> None:
        clock.now += 120

    lab = ReplayLab(on_request=late)
    outcome = run(verified("poc_chain_idor"), guard, lab, clock=clock)
    assert outcome.reason == Reason.DEADLINE


def test_the_deadline_is_checked_while_a_body_streams(guard) -> None:
    clock = FakeClock()

    def trickle() -> Iterator[bytes]:
        for _ in range(10):
            clock.now += 10
            yield b"x"

    lab = ReplayLab(on_request=lambda r: httpx.Response(200, headers=JSON_H, content=trickle()))
    outcome = run(verified("poc_chain_idor"), guard, lab, clock=clock, deadline_s=25)
    assert outcome.reason == Reason.DEADLINE


def test_the_deadline_is_checked_after_the_last_chunk(guard) -> None:
    clock = FakeClock()

    def late_end() -> Iterator[bytes]:
        yield b"{}"
        clock.now += 100

    lab = ReplayLab(on_request=lambda r: httpx.Response(200, headers=JSON_H, content=late_end()))
    assert run(verified("poc_chain_idor"), guard, lab, clock=clock).reason == Reason.DEADLINE


def test_an_oversized_response_is_cut_off(guard) -> None:
    lab = ReplayLab(on_request=lambda r: httpx.Response(200, content=b"x" * 5000))
    outcome = run(verified("poc_chain_idor"), guard, lab, max_response_bytes=1024)
    assert outcome.reason == Reason.TOO_LARGE


def test_each_step_uses_its_own_timeout(guard) -> None:
    seen: list[Any] = []
    lab = ReplayLab(on_request=lambda r: seen.append(r.extensions["timeout"]))
    data = doc("poc_chain_idor")
    data["steps"][1]["timeout_ms"] = 1500
    data["control_check"]["timeout_ms"] = 700
    run(PocReplay.model_validate(data), guard, lab)
    assert [t["read"] for t in seen] == [5.0, 1.5, 0.7]


# ---- placeholders and bodies --------------------------------------------------------------


def test_extracted_values_are_kept_in_the_callers_secret_store(guard) -> None:
    secrets = SecretStore()
    run(verified("poc_chain_idor"), guard, ReplayLab(), secrets=secrets)
    assert secrets.found_in(f"x {TOKEN} y")


def test_string_bodies_are_sent_as_given_with_placeholders_resolved(guard) -> None:
    data = doc("poc_chain_idor")
    data["steps"][1].update(
        method="POST",
        body="token={{s1.token}}&n=1",
        headers={"Content-Type": "text/plain", "Authorization": "Bearer {{s1.token}}"},
    )
    lab = ReplayLab()
    run(PocReplay.model_validate(data), guard, lab)
    assert lab.requests[1].content == f"token={TOKEN}&n=1".encode()


def test_blue_can_replay_under_its_own_exercise(guard) -> None:
    lab = ReplayLab()
    run(verified("poc_chain_idor"), guard, lab, exercise_run_id=OTHER_RUN)
    assert {r.headers["x-exercise-run-id"] for r in lab.requests} == {OTHER_RUN}


# ---- plan: refused before any request -----------------------------------------------------


def _tampered(change: Callable[[PocReplay], None]) -> PocReplay:
    poc = verified("poc_chain_idor")
    change(poc)
    return poc


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda p: p.steps.reverse(), "not an earlier step"),
        (lambda p: p.steps.append(p.steps[0]), "duplicate step s1"),
        (lambda p: p.steps[1].depends_on.clear(), "placeholder s1.token"),
        (lambda p: p.steps[0].extract.clear(), "placeholder s1.token"),
        (lambda p: p.steps[0].extract.update(bid="$..bid"), "unsupported JSONPath"),
        (lambda p: setattr(p.steps[0].expected, "json_path", "$.a[*]"), "unsupported JSONPath"),
        (lambda p: setattr(p.auth, "login_step", "s7"), "auth.login_step s7"),
        (lambda p: setattr(p.assertions.failure[0], "step_id", "s9"), "s9, which is not a step"),
        (lambda p: setattr(p.assertions.failure[0], "op", "contains"), "operator not supported"),
    ],
)
def test_a_tampered_poc_is_refused_before_any_request(guard, change, message) -> None:
    lab = ReplayLab()
    with pytest.raises(ReplayPlanError, match=message):
        run(_tampered(change), guard, lab)
    assert lab.requests == []


def test_control_placeholders_must_be_extracted_somewhere(guard) -> None:
    poc = verified("poc_chain_idor")
    poc.control_check.benign_request.headers["Authorization"] = "Bearer {{s2.token}}"
    with pytest.raises(ReplayPlanError, match="control check: placeholder s2.token"):
        plan_replay(poc)


URL_PLACEHOLDERS = {
    "path": "http://juice-shop.lab:3000/rest/basket/{{s1.basket_id}}",
    "path-segment-part": "http://juice-shop.lab:3000/rest/basket/id-{{s1.basket_id}}/items",
    "query": "http://juice-shop.lab:3000/rest/basket/2?session={{s1.token}}",
    "fragment": "http://juice-shop.lab:3000/rest/basket/2#{{s1.token}}",
    "host": "http://{{s1.basket_id}}.juice-shop.lab:3000/rest/basket/2",
    "unclosed": "http://juice-shop.lab:3000/rest/basket/{{s1.token",
}


def _poc_with_url(where: str, url: str) -> PocReplay:
    data = doc("poc_chain_idor")
    if where == "step":
        data["steps"][1]["url"] = url
    else:
        data["control_check"]["benign_request"]["url"] = url
    return PocReplay.model_validate(data)


@pytest.mark.parametrize("where", ["step", "control"])
@pytest.mark.parametrize("url", URL_PLACEHOLDERS.values(), ids=URL_PLACEHOLDERS.keys())
def test_extracted_values_are_never_placed_in_a_url(guard, where, url) -> None:
    """B4: request URLs are logged (httpx, scope guard); values may be secrets."""
    lab = ReplayLab()
    with pytest.raises(ReplayPlanError, match="placeholders are not allowed in URLs"):
        run(_poc_with_url(where, url), guard, lab)
    assert lab.requests == []


def test_plan_needs_a_poc() -> None:
    with pytest.raises(TypeError):
        plan_replay(doc("poc_chain_idor"))  # type: ignore[arg-type]


# ---- determinism, digest, leakage, isolation ----------------------------------------------


def test_the_same_poc_and_responses_give_the_same_outcome(guard) -> None:
    first = run(verified("poc_chain_idor"), guard, ReplayLab())
    second = run(verified("poc_chain_idor"), guard, ReplayLab())
    assert first == second


def test_the_digest_ignores_only_what_promotion_changes() -> None:
    data = doc("poc_chain_idor")
    poc = PocReplay.model_validate(data)
    assert poc_digest(poc) == poc_digest(as_candidate(data))
    data["steps"][1]["timeout_ms"] = 4000
    assert poc_digest(PocReplay.model_validate(data)) != poc_digest(poc)


def _capture_everything(caplog) -> None:
    """Worst case: DEBUG on every relevant logger, whatever earlier code configured.

    (The recon CLI quiets ``httpx`` to WARNING; the engine must not rely on that.)
    """
    for name in (None, "httpx", "httpcore", "red_team"):
        caplog.set_level(logging.DEBUG, logger=name)


def _all_log_text(caplog) -> str:
    """Every captured record from every logger, formatted with any exception text."""
    formatter = logging.Formatter("%(name)s %(levelname)s %(message)s")
    return "\n".join(formatter.format(record) for record in caplog.records)


def test_no_logger_sees_an_extracted_value(guard, caplog) -> None:
    """B4/B3 regression across ALL loggers: httpx, the scope guard and the engine."""
    _capture_everything(caplog)
    second = "c2Vzc2lvbi1zZWNvbmQtdmFsdWU"  # synthetic
    data = doc("poc_chain_idor")
    data["steps"][1].update(method="POST", body={"basket": "{{s1.basket_id}}"})
    non_ascii = {"authentication": {"token": "t\u0142" + TOKEN, "bid": 1}}
    outcomes = [
        run(
            PocReplay.model_validate(data),
            guard,
            ReplayLab(login={"authentication": {"token": TOKEN, "bid": second}}),
        ),
        run(verified("poc_reflected_xss"), guard, ReplayLab(), probe=StubProbe(raises=True)),
        run(verified("poc_chain_idor"), guard, ReplayLab(login=non_ascii)),
    ]
    text = _all_log_text(caplog) + repr(outcomes)
    names = {record.name for record in caplog.records}
    assert {"httpx", "red_team.scope", "red_team.verification.replay"} <= names
    for value in (TOKEN, second):
        assert value not in text


def test_the_log_check_would_catch_a_url_leak(guard, caplog, monkeypatch) -> None:
    """Proves the check above is not vacuous: without B4, a path value reaches the logs."""
    _capture_everything(caplog)
    engine = importlib.import_module("red_team.verification.replay")
    monkeypatch.setattr(engine, "_no_url_placeholders", lambda where, url: None)
    path_value = "c2Vzc2lvbi1wYXRoLXZhbHVl"  # synthetic; not token-shaped for the mask
    data = doc("poc_chain_idor")
    data["steps"][1]["url"] = "http://juice-shop.lab:3000/rest/basket/{{s1.basket_id}}"
    lab = ReplayLab(login={"authentication": {"token": TOKEN, "bid": path_value}})
    run(PocReplay.model_validate(data), guard, lab)
    leaked_in = {r.name for r in caplog.records if path_value in r.getMessage()}
    assert {"httpx", "red_team.scope"} <= leaked_in


def test_outcomes_and_logs_carry_no_urls_values_or_bodies(guard, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    outcomes = [
        run(verified("poc_chain_idor"), guard, ReplayLab()),
        run(verified("poc_reflected_xss"), guard, ReplayLab(), probe=StubProbe(raises=True)),
        run(
            verified("poc_chain_idor"), guard, ReplayLab(login={"authentication": {"token": TOKEN}})
        ),
    ]
    text = repr(outcomes) + "\n".join(
        r.getMessage() for r in caplog.records if r.name.startswith("red_team.verification")
    )
    for forbidden in (
        TOKEN,
        "juice-shop.lab",
        "http",
        "lab-only-pass",
        "UserId",
        "reflected-marker",
    ):
        assert forbidden not in text
    assert "poc_replay poc_id=fec12cf9-cea2-45b7-bfaa-03b9aaf9a0d8 result=vulnerable" in text


def test_the_package_does_not_depend_on_recon_or_the_orchestrator() -> None:
    allowed = (
        "red_team.models",
        "red_team.scope",
        "red_team.reporting.export_guard",
        "red_team.verification",
    )
    folder = Path(verification_pkg.__file__).parent
    for source in folder.glob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith("red_team")
            ):
                assert node.module.startswith(allowed), (source.name, node.module)
            if isinstance(node, ast.Import):
                assert not any(a.name.startswith("red_team") for a in node.names)


def test_placeholders_inside_nested_body_lists_are_resolved(guard) -> None:
    data = doc("poc_chain_idor")
    data["steps"][1].update(
        method="POST", body={"items": [{"t": "{{s1.token}}"}, "{{s1.basket_id}}"]}
    )
    lab = ReplayLab()
    run(PocReplay.model_validate(data), guard, lab)
    assert json.loads(lab.requests[1].content) == {"items": [{"t": TOKEN}, "1"]}


def test_a_zero_deadline_sends_nothing(guard) -> None:
    lab = ReplayLab()
    outcome = run(verified("poc_chain_idor"), guard, lab, deadline_s=0)
    assert outcome.reason == Reason.DEADLINE and lab.requests == []


def test_a_login_that_is_not_json_fails_its_expected_path(guard) -> None:
    lab = ReplayLab(
        on_request=lambda r: (
            httpx.Response(200, text="<html>welcome</html>")
            if r.url.path.endswith("login")
            else None
        )
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.reason == Reason.AUTH_FAILED


def test_rendering_still_fails_closed_if_planning_were_bypassed(guard, monkeypatch) -> None:
    """Defence in depth: a placeholder with no value is a stop, never a raw request."""
    # the package re-exports the function ``replay``; fetch the module itself
    engine = importlib.import_module("red_team.verification.replay")

    poc = verified("poc_chain_idor")
    poc.control_check.benign_request.headers["Authorization"] = "Bearer {{s2.token}}"
    monkeypatch.setattr(engine, "plan_replay", lambda _poc: None)
    lab = ReplayLab()
    outcome = run(poc, guard, lab)
    assert outcome.reason == "placeholder_missing"
    assert lab.paths == ["/rest/user/login", "/rest/basket/2"]  # the control was never sent


# ---- B2: contradictory evidence -------------------------------------------------------------


def test_success_and_failure_signals_together_are_contradictory(guard) -> None:
    data = doc("poc_chain_idor")
    data["assertions"]["failure"].append(
        {"step_id": "s2", "subject": "status", "op": "eq", "value": 200, "json_path": None}
    )
    outcome = run(PocReplay.model_validate(data), guard, ReplayLab())
    assert outcome.success == (Verdict.HOLDS,)
    assert Verdict.HOLDS in outcome.failure
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.CONTRADICTORY_EVIDENCE
    assert outcome.evidence_verifier is None


def test_an_unknown_failure_signal_blocks_a_vulnerable_result(guard) -> None:
    data = doc("poc_chain_idor")
    data["assertions"]["failure"].append(
        {
            "step_id": "s2",
            "subject": "evidence_observed",
            "op": "eq",
            "value": True,
            "json_path": None,
        }
    )
    outcome = run(PocReplay.model_validate(data), guard, ReplayLab())  # default probe: unavailable
    assert outcome.success == (Verdict.HOLDS,) and Verdict.UNKNOWN in outcome.failure
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.EVIDENCE_UNAVAILABLE


# ---- B3: values that cannot be sent safely ----------------------------------------------------


def test_a_non_ascii_value_bound_for_a_header_is_refused_without_an_exception(guard) -> None:
    value = "tł" + TOKEN
    lab = ReplayLab(login={"authentication": {"token": value, "bid": 1}})
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.UNSAFE_HEADER_VALUE
    assert lab.paths == ["/rest/user/login"]  # the header was never built
    assert value not in repr(outcome) and TOKEN not in repr(outcome)


def test_a_non_ascii_value_may_still_travel_in_a_json_body(guard) -> None:
    data = doc("poc_chain_idor")
    data["steps"][1].update(method="POST", body={"basket": "{{s1.basket_id}}"})
    lab = ReplayLab(login={"authentication": {"token": TOKEN, "bid": "korb-ü"}})
    outcome = run(PocReplay.model_validate(data), guard, lab)
    assert json.loads(lab.requests[1].content) == {"basket": "korb-ü"}
    assert outcome.result is ReplayResult.VULNERABLE


def test_a_header_httpx_cannot_encode_is_caught_not_raised(guard) -> None:
    """Backstop: the UnicodeEncodeError (whose repr holds the whole header) never escapes."""
    data = doc("poc_chain_idor")
    data["steps"][1]["headers"]["X-Note"] = "café-ł"
    lab = ReplayLab()
    outcome = run(PocReplay.model_validate(data), guard, lab)
    assert outcome.reason == Reason.UNSAFE_HEADER_VALUE
    assert lab.paths == ["/rest/user/login"]


# ---- B5: a broken or throttled server proves nothing -----------------------------------------


@pytest.mark.parametrize("status", [500, 502, 503, 504, 429])
def test_an_unexpected_server_error_on_the_attack_step_is_inconclusive(guard, status) -> None:
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(status) if r.url.path == "/rest/basket/2" else None
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert outcome.reason == Reason.UNEXPECTED_RESPONSE
    assert lab.paths == ["/rest/user/login", "/rest/basket/2"]  # control never sent
    assert outcome.steps[-1].status == status


def test_a_server_error_the_step_expects_is_judged_by_the_assertions(guard) -> None:
    data = doc("poc_chain_idor")
    data["steps"][1]["expected"] = {"status": 500, "json_path": None, "body_contains": None}
    data["assertions"]["success"] = [
        {"step_id": "s2", "subject": "status", "op": "eq", "value": 500, "json_path": None}
    ]
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(500) if r.url.path == "/rest/basket/2" else None
    )
    outcome = run(PocReplay.model_validate(data), guard, lab)
    assert outcome.result is ReplayResult.VULNERABLE


@pytest.mark.parametrize("status", [400, 404, 403])
def test_ordinary_client_errors_are_still_judged_by_the_assertions(guard, status) -> None:
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(status) if r.url.path == "/rest/basket/2" else None
    )
    assert run(verified("poc_chain_idor"), guard, lab).result is ReplayResult.PATCHED


def test_a_server_error_on_a_setup_step_stays_a_setup_failure(guard) -> None:
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(503) if r.url.path.endswith("login") else None
    )
    assert run(verified("poc_chain_idor"), guard, lab).reason == Reason.AUTH_FAILED


def test_open_team_decision_401_on_the_idor_attack_step_is_currently_patched(guard) -> None:
    """Pinned, NOT endorsed: STD s.5 says auth failure is inconclusive, while the shared
    poc_chain_idor.json lists ``status eq 401`` as a failure (patched) assertion. This test
    records today's behaviour until the team decides; see the replay module docstring."""
    lab = ReplayLab(
        on_request=lambda r: httpx.Response(401) if r.url.path == "/rest/basket/2" else None
    )
    outcome = run(verified("poc_chain_idor"), guard, lab)
    assert outcome.result is ReplayResult.PATCHED
    assert outcome.failure == (Verdict.HOLDS, Verdict.FAILS)
