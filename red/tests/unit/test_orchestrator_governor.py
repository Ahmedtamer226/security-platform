"""M03-04 loop governor: budgets, duplicate payloads, per-host throttling. Offline only.

Time is a fake clock whose ``sleep`` only advances it; HTTP goes to an
``httpx.MockTransport`` behind the real scope guard.
"""

from __future__ import annotations

import itertools
import logging
import math

import httpx
import pytest

from red_team.models.asm import AttackSurfaceMap
from red_team.orchestrator.governor import (
    AttemptTicket,
    GovernorError,
    GovernorLimits,
    LoopGovernor,
    SkipAttemptError,
    StopRunError,
    governed_client,
)
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore, MemoryStoreError
from red_team.reporting.secrets import SecretStore
from red_team.scope import OutOfScopeError
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json

LAB = "http://juice-shop.lab:3000"
FLASK = "http://flask-lab.lab:5000"
PAYLOAD_MARKER = "marker-payload-never-logged"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 6))
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def memory() -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json")))
    return store


def make(memory: MemoryStore, clock: FakeClock, **limits) -> LoopGovernor:
    return LoopGovernor(memory, GovernorLimits(**limits), clock=clock, sleep=clock.sleep)


def request(url: str = LAB + "/search") -> httpx.Request:
    return httpx.Request("GET", url)


def response(status: int, url: str = LAB + "/search", **headers: str) -> httpx.Response:
    return httpx.Response(status, headers=headers, request=request(url))


# ---- limits -------------------------------------------------------------------------------


def test_default_limits_are_finite_and_conservative() -> None:
    limits = GovernorLimits()
    assert limits.max_steps == 50 and limits.max_requests == 500
    assert limits.rate_per_host == 2.0 and limits.burst == 4


@pytest.mark.parametrize(
    "name", ["max_steps", "max_requests", "max_attempts_per_endpoint", "burst"]
)
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "3", None])
def test_count_limits_must_be_positive_integers(name, value) -> None:
    with pytest.raises(ValueError, match=name):
        GovernorLimits(**{name: value})


@pytest.mark.parametrize(
    "name", ["max_duration_s", "rate_per_host", "backoff_base_s", "backoff_max_s"]
)
@pytest.mark.parametrize("value", [0, -0.5, math.nan, math.inf, True, "1", None])
def test_numeric_limits_must_be_positive_and_finite(name, value) -> None:
    with pytest.raises(ValueError, match=name):
        GovernorLimits(**{name: value})


def test_backoff_cap_cannot_be_below_its_base() -> None:
    with pytest.raises(ValueError, match="backoff_max_s"):
        GovernorLimits(backoff_base_s=5, backoff_max_s=1)


def test_limits_are_frozen() -> None:
    with pytest.raises(AttributeError):
        GovernorLimits().max_steps = 10**9  # type: ignore[misc]


def test_constructor_type_checks(memory) -> None:
    with pytest.raises(TypeError, match="MemoryStore"):
        LoopGovernor(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="GovernorLimits"):
        LoopGovernor(memory, {"max_steps": 5})  # type: ignore[arg-type]
    assert LoopGovernor(memory).limits == GovernorLimits()


# ---- step and time budgets ----------------------------------------------------------------


def test_the_step_budget_stops_the_run(memory, clock) -> None:
    governor = make(memory, clock, max_steps=3)
    assert [governor.begin_step() for _ in range(3)] == [1, 2, 3]
    with pytest.raises(StopRunError) as err:
        governor.begin_step()
    assert err.value.code == "step_budget" and governor.stopped == "step_budget"
    assert governor.steps == 3
    assert repr(governor) == "LoopGovernor(steps=3/3, requests=0/500, stopped=step_budget)"


def test_a_stop_is_sticky_even_if_the_caller_ignores_it(memory, clock, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="red_team")
    governor = make(memory, clock, max_steps=1)
    governor.begin_step()
    for _ in range(5):  # a careless loop that swallows the stop
        with pytest.raises(StopRunError, match="step_budget"):
            governor.begin_step()
    with pytest.raises(StopRunError, match="step_budget"):
        governor.admit(memory.endpoint("ep-002"), {"q": "x"}, technique="probe")
    with pytest.raises(StopRunError, match="step_budget"):
        governor.before_request(request())
    assert governor.steps == 1 and governor.requests == 0
    stops = [r for r in caplog.records if "governor_stop" in r.getMessage()]
    assert len(stops) == 1  # logged once, not on every retry


def test_the_time_budget_stops_the_run(memory, clock) -> None:
    governor = make(memory, clock, max_duration_s=60)
    governor.begin_step()
    clock.now += 60  # exactly at the limit is still allowed
    governor.begin_step()
    clock.now += 0.001
    with pytest.raises(StopRunError, match="time_budget"):
        governor.begin_step()


def test_a_wait_that_would_overrun_the_time_budget_stops_instead_of_sleeping(memory, clock) -> None:
    governor = make(memory, clock, max_duration_s=10, rate_per_host=0.05, burst=1)
    governor.before_request(request())  # uses the burst token
    with pytest.raises(StopRunError, match="time_budget"):
        governor.before_request(request())  # the next token is 20 s away
    assert clock.sleeps == [] and governor.requests == 1


def test_an_infinite_agent_loop_terminates(memory, clock) -> None:
    """The SRS case: an agent that never decides to stop is still stopped."""
    governor = make(memory, clock, max_steps=20, max_requests=1000)
    search = memory.endpoint("ep-002")
    skipped = 0
    with pytest.raises(StopRunError, match="step_budget"):
        for _ in itertools.count():  # the agent wants to retry the same idea forever
            governor.begin_step()
            try:
                ticket = governor.admit(search, {"q": "same-idea"}, technique="xss.reflected")
            except SkipAttemptError:
                skipped += 1
                continue
            governor.finish(ticket, AttemptOutcome.FAILED)
    assert skipped == 19 and len(memory.attempts()) == 1


# ---- duplicate payloads -------------------------------------------------------------------


def test_a_payload_already_in_the_memory_ledger_is_skipped(memory, clock) -> None:
    governor = make(memory, clock)
    basket = memory.endpoint("ep-004")
    ticket = governor.admit(basket, {"ProductId": 1, "BasketId": "2"}, technique="idor.basket")
    governor.finish(ticket, AttemptOutcome.FAILED)
    assert memory.failed_attempts(basket)[0].fingerprint == ticket.fingerprint
    with pytest.raises(SkipAttemptError) as err:
        governor.admit(basket, {"BasketId": "2", "ProductId": 1}, technique="idor.basket")
    assert err.value.code == "duplicate_payload"
    # same payload, another endpoint, or a changed value: allowed
    governor.admit(memory.endpoint("ep-002"), {"ProductId": 1, "BasketId": "2"}, technique="t")
    governor.admit(basket, {"ProductId": 1, "BasketId": "3"}, technique="idor.basket")


def test_an_admitted_but_unfinished_payload_is_also_a_duplicate(memory, clock) -> None:
    governor = make(memory, clock)
    governor.admit(memory.endpoint("ep-002"), "same", technique="t")
    with pytest.raises(SkipAttemptError, match="duplicate_payload"):
        governor.admit(memory.endpoint("ep-002"), "same", technique="t")


def test_duplicates_survive_a_restart_through_the_memory_snapshot(memory, clock) -> None:
    governor = make(memory, clock)
    governor.finish(governor.admit(memory.endpoint("ep-002"), "x", technique="t"), "failed")
    restored = MemoryStore.from_snapshot(memory.snapshot(), SecretStore())
    with pytest.raises(SkipAttemptError, match="duplicate_payload"):
        make(restored, clock).admit(restored.endpoint("ep-002"), "x", technique="t")


def test_the_per_endpoint_budget_counts_recorded_and_open_attempts(memory, clock) -> None:
    governor = make(memory, clock, max_attempts_per_endpoint=3)
    search = memory.endpoint("ep-002")
    governor.finish(governor.admit(search, "a", technique="t"), "failed")
    governor.finish(governor.admit(search, "b", technique="t"), "error")
    governor.admit(search, "c", technique="t")  # open
    with pytest.raises(SkipAttemptError) as err:
        governor.admit(search, "d", technique="t")
    assert err.value.code == "endpoint_budget"
    governor.admit(memory.endpoint("ep-001"), "d", technique="t")  # other endpoints go on


def test_admit_refuses_what_memory_would_refuse_before_anything_is_sent(memory, clock) -> None:
    governor = make(memory, clock)
    stranger = memory.endpoint("ep-002").model_copy(update={"url": LAB + "/elsewhere"})
    with pytest.raises(MemoryStoreError, match="unknown_endpoint"):
        governor.admit(stranger, "x", technique="t")
    with pytest.raises(MemoryStoreError, match="invalid_payload"):
        governor.admit(memory.endpoint("ep-002"), {1, 2}, technique="t")
    with pytest.raises(MemoryStoreError, match="invalid_technique"):
        governor.admit(memory.endpoint("ep-002"), "x", technique="Free text")


# ---- tickets ------------------------------------------------------------------------------


def test_a_ticket_finishes_once_and_never_shows_its_payload(memory, clock) -> None:
    governor = make(memory, clock)
    ticket = governor.admit(memory.endpoint("ep-002"), PAYLOAD_MARKER, technique="t")
    assert PAYLOAD_MARKER not in repr(ticket)
    governor.finish(ticket, AttemptOutcome.CANDIDATE)
    with pytest.raises(GovernorError, match="unknown_ticket"):
        governor.finish(ticket, AttemptOutcome.FAILED)
    assert [a.outcome for a in memory.attempts()] == [AttemptOutcome.CANDIDATE]


def test_foreign_or_forged_tickets_are_refused(memory, clock) -> None:
    governor, other = make(memory, clock), make(memory, clock)
    ticket = other.admit(memory.endpoint("ep-002"), "x", technique="t")
    forged = AttemptTicket(ticket.fingerprint, ticket.endpoint, "t", "x")
    for bad in (ticket, forged, "ticket", None):
        with pytest.raises(GovernorError, match="unknown_ticket"):
            governor.finish(bad, AttemptOutcome.FAILED)  # type: ignore[arg-type]
    with pytest.raises(GovernorError, match="unknown_ticket"):
        other.finish(forged, AttemptOutcome.FAILED)
    assert memory.attempts() == ()


def test_a_bad_outcome_leaves_the_ticket_open(memory, clock) -> None:
    governor = make(memory, clock)
    ticket = governor.admit(memory.endpoint("ep-002"), "x", technique="t")
    with pytest.raises(ValueError, match="succeeded"):
        governor.finish(ticket, "succeeded")  # type: ignore[arg-type]
    governor.finish(ticket, AttemptOutcome.BLOCKED)
    assert len(memory.attempts()) == 1


def test_a_full_memory_still_closes_the_ticket(clock) -> None:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore(), max_attempts=1)
    store.add_surface(AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json")))
    governor = make(store, clock)
    first = governor.admit(store.endpoint("ep-002"), "a", technique="t")
    second = governor.admit(store.endpoint("ep-002"), "b", technique="t")
    governor.finish(first, "failed")
    with pytest.raises(MemoryStoreError, match="memory_full"):
        governor.finish(second, "failed")
    with pytest.raises(GovernorError, match="unknown_ticket"):
        governor.finish(second, "failed")


# ---- request budget and throttling --------------------------------------------------------


def test_the_request_budget_stops_the_run(memory, clock) -> None:
    governor = make(memory, clock, max_requests=3, burst=10)
    for _ in range(3):
        governor.before_request(request())
    with pytest.raises(StopRunError, match="request_budget"):
        governor.before_request(request())
    assert governor.requests == 3


def test_requests_are_paced_per_host_by_a_token_bucket(memory, clock) -> None:
    governor = make(memory, clock, rate_per_host=2.0, burst=3)
    for _ in range(3):
        governor.before_request(request())
    assert clock.sleeps == []  # the burst
    governor.before_request(request())
    governor.before_request(request())
    assert clock.sleeps == [0.5, 0.5]  # then 2 per second
    governor.before_request(request(FLASK + "/"))  # another host has its own bucket
    assert clock.sleeps == [0.5, 0.5]
    governor.before_request(request("http://JUICE-SHOP.lab:3000/x"))  # same host, any case
    assert clock.sleeps == [0.5, 0.5, 0.5]


def test_an_idle_host_refills_only_up_to_the_burst(memory, clock) -> None:
    governor = make(memory, clock, rate_per_host=1.0, burst=2)
    governor.before_request(request())
    clock.now += 600  # long idle, well inside the time budget
    for _ in range(2):
        governor.before_request(request())
    governor.before_request(request())
    assert clock.sleeps == [1.0]


def test_a_long_run_never_exceeds_the_rate(memory, clock) -> None:
    governor = make(memory, clock, rate_per_host=5.0, burst=5, max_requests=10_000)
    start = clock.now
    for _ in range(505):
        governor.before_request(request())
    # 5 burst + 500 paced at 5/s needs at least 100 s
    assert clock.now - start == pytest.approx(100.0)


@pytest.mark.parametrize("status", [429, 503])
def test_throttle_answers_back_off_exponentially_up_to_the_cap(memory, clock, status) -> None:
    governor = make(memory, clock, burst=100, backoff_base_s=2, backoff_max_s=10)
    for expected in (2.0, 4.0, 8.0, 10.0, 10.0):
        governor.after_response(response(status))
        governor.before_request(request())
        assert clock.sleeps[-1] == pytest.approx(expected)
    governor.before_request(request(FLASK + "/"))  # other hosts are not slowed
    assert len(clock.sleeps) == 5


def test_a_normal_answer_resets_the_backoff(memory, clock) -> None:
    governor = make(memory, clock, burst=100, backoff_base_s=2)
    governor.after_response(response(429))
    governor.after_response(response(429))
    governor.after_response(response(200))
    clock.now += 100
    governor.after_response(response(429))
    governor.before_request(request())
    assert clock.sleeps == [2.0]


@pytest.mark.parametrize(
    ("retry_after", "expected"),
    [
        ("7", 7.0),
        (" 7 ", 7.0),
        ("1", 2.0),
        ("9999", 30.0),
        ("Wed, 21 Oct 2026 07:28:00 GMT", 2.0),
        ("-5", 2.0),
        ("", 2.0),
    ],
)
def test_retry_after_is_honoured_within_the_cap(memory, clock, retry_after, expected) -> None:
    governor = make(memory, clock, burst=100, backoff_base_s=2, backoff_max_s=30)
    governor.after_response(response(429, **{"Retry-After": retry_after}))
    governor.before_request(request())
    assert clock.sleeps == [pytest.approx(expected)]


# ---- the governed, scope-guarded client ---------------------------------------------------


@pytest.fixture
def lab_calls() -> list[str]:
    return []


@pytest.fixture
def lab(lab_calls) -> httpx.MockTransport:
    def handler(req: httpx.Request) -> httpx.Response:
        lab_calls.append(str(req.url))
        return httpx.Response(429 if req.url.path == "/busy" else 200, json={"ok": True})

    return httpx.MockTransport(handler)


def test_the_governed_client_paces_every_request(
    memory, clock, guard, correlation, lab, lab_calls
) -> None:
    governor = make(memory, clock, rate_per_host=1.0, burst=2, backoff_base_s=4)
    with governed_client(governor, guard, transport=lab, correlation=correlation) as client:
        for _ in range(3):
            assert client.get(LAB + "/search").status_code == 200
        assert clock.sleeps == [1.0]
        assert client.get(LAB + "/busy").status_code == 429  # the after-response hook sees it
        client.get(LAB + "/search")
    assert clock.sleeps[-1] == pytest.approx(4.0)
    assert governor.requests == 5 and len(lab_calls) == 5


def test_a_stopped_run_sends_nothing(memory, clock, guard, correlation, lab, lab_calls) -> None:
    governor = make(memory, clock, max_requests=1)
    with governed_client(governor, guard, transport=lab, correlation=correlation) as client:
        client.get(LAB + "/search")
        with pytest.raises(StopRunError, match="request_budget"):
            client.get(LAB + "/search")
    assert len(lab_calls) == 1


def test_the_scope_guard_still_refuses_out_of_scope_targets(
    memory, clock, guard, correlation, lab, lab_calls
) -> None:
    governor = make(memory, clock)
    with governed_client(governor, guard, transport=lab, correlation=correlation) as client:
        with pytest.raises(OutOfScopeError):
            client.get("http://public.example/")
    assert lab_calls == []
    assert governor.requests == 1  # a refused request still costs budget


def test_caller_hooks_run_after_the_governor(memory, clock, guard, correlation, lab) -> None:
    order: list[str] = []
    governor = make(memory, clock)
    hooks = {
        "request": [lambda r: order.append(f"caller:{governor.requests}")],
        "response": [lambda r: order.append("caller-response")],
    }
    with governed_client(
        governor, guard, transport=lab, correlation=correlation, event_hooks=hooks
    ) as client:
        client.get(LAB + "/search")
    assert order == ["caller:1", "caller-response"]


def test_the_governed_client_is_offline_only_for_now(memory, clock, guard, correlation) -> None:
    governor = make(memory, clock)

    class Subclassed(httpx.MockTransport):
        pass

    for transport in (None, httpx.HTTPTransport(), Subclassed(lambda r: httpx.Response(200))):
        with pytest.raises(ValueError, match="MockTransport"):
            governed_client(governor, guard, transport=transport, correlation=correlation)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopGovernor"):
        governed_client(
            object(),
            guard,
            transport=httpx.MockTransport(lambda r: httpx.Response(200)),
            correlation=correlation,
        )  # type: ignore[arg-type]


@pytest.mark.parametrize("option", ["mounts", "proxy", "trust_env"])
def test_scope_bypass_options_are_still_refused(
    memory, clock, guard, correlation, lab, option
) -> None:
    with pytest.raises(ValueError, match=option):
        governed_client(
            make(memory, clock), guard, transport=lab, correlation=correlation, **{option: None}
        )


def test_governor_logs_hold_no_path_payload_or_secret(
    memory, clock, guard, correlation, lab, caplog
) -> None:
    for name in (None, "red_team", "httpx", "httpcore"):
        caplog.set_level(logging.DEBUG, logger=name)
    token = "c2Vzc2lvbi1jb29r" + "aWUtc3ludGhldGlj"  # synthetic
    memory.put_secret("cookie", "juice-shop.lab:3000", "token", token)
    governor = make(memory, clock, burst=1, max_attempts_per_endpoint=1)
    search = memory.endpoint("ep-002")
    governor.finish(governor.admit(search, PAYLOAD_MARKER, technique="t"), "failed")
    for payload in (PAYLOAD_MARKER, "another"):
        with pytest.raises(SkipAttemptError):
            governor.admit(search, payload, technique="t")
    governor.after_response(response(429, url=LAB + "/rest/secret-path"))
    governor.before_request(request(LAB + "/rest/secret-path"))
    text = "\n".join(
        r.getMessage() for r in caplog.records if r.name.startswith("red_team.orchestrator")
    )
    assert "governor_skip code=duplicate_payload host=juice-shop.lab:3000" in text
    assert "governor_backoff host=juice-shop.lab:3000 status=429" in text
    assert "governor_wait" in text
    for leak in (PAYLOAD_MARKER, "/search", "/rest", token):
        assert leak not in text
