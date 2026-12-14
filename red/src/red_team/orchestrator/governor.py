"""M03-04 loop prevention and rate governor (SRS M03-04, P0).

"Enforce max step budgets, duplicate payload hashing, and request throttling so the
agent never enters infinite loops or accidentally DoS-crashes lab targets."

One :class:`LoopGovernor` per exercise run, next to that run's
:class:`~red_team.orchestrator.memory.MemoryStore`. It enforces:

* **budgets** (:class:`GovernorLimits`, all injectable): reasoning steps, HTTP
  requests, attempts per endpoint, and wall-clock time for the whole run;
* **duplicate payloads**: an attempt whose
  :func:`~red_team.orchestrator.fingerprint.payload_fingerprint` is already in the
  memory ledger, or admitted and not yet finished, is skipped;
* **throttling**: a token bucket per target host (``host:port``), plus a cool-down
  when the target answers 429 or 503 (``Retry-After`` honoured up to a cap). It is
  fed into the scope-guarded client through httpx event hooks
  (:func:`governed_client`), so every request is counted and paced *before* the
  scoped transport checks and sends it. Like the R1 replay library, the governed
  client is offline only for now (``httpx.MockTransport``).

Two kinds of refusal:

* :class:`SkipAttemptError` (``duplicate_payload``, ``endpoint_budget``): skip this
  attempt, the loop may go on;
* :class:`StopRunError` (``step_budget``, ``request_budget``, ``time_budget``): the run
  must end. A stop is **sticky**: once raised, every later call raises it again, so a
  loop that catches it and carries on still cannot make progress.

Typical loop::

    while True:
        governor.begin_step()                      # StopRunError ends the run
        endpoint, payload, technique = plan(...)
        try:
            ticket = governor.admit(endpoint, payload, technique=technique)
        except SkipAttemptError:
            continue
        outcome = execute(client, endpoint, payload)   # client from governed_client()
        governor.finish(ticket, outcome)               # recorded in memory

The clock and the sleep function are injectable; nothing here touches the network.
Log lines carry codes, counts and the host only, never a URL path, payload or value.
"""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

import httpx

from red_team.models.asm import Endpoint
from red_team.orchestrator.fingerprint import payload_fingerprint
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore, check_technique
from red_team.scope import CorrelationContext, ScopeGuard, build_scoped_client

log = logging.getLogger(__name__)

THROTTLE_STATUSES: Final = frozenset({429, 503})


class GovernorError(Exception):
    """Base of every governor refusal; ``code`` is fixed text and holds no value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SkipAttemptError(GovernorError):
    """Skip this attempt; the loop may continue."""


class StopRunError(GovernorError):
    """A budget is exhausted: the run must end."""


@dataclass(frozen=True, slots=True)
class GovernorLimits:
    """Every limit the governor enforces. Defaults suit a single local lab target."""

    max_steps: int = 50
    max_requests: int = 500
    max_attempts_per_endpoint: int = 25
    max_duration_s: float = 1800.0
    #: sustained requests per second to one host, and the burst allowed on top
    rate_per_host: float = 2.0
    burst: int = 4
    #: cool-down after a 429/503: first value, doubling per repeat, capped
    backoff_base_s: float = 2.0
    backoff_max_s: float = 60.0

    def __post_init__(self) -> None:
        for name in ("max_steps", "max_requests", "max_attempts_per_endpoint", "burst"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("max_duration_s", "rate_per_host", "backoff_base_s", "backoff_max_s"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"{name} must be a positive number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive number")
        if self.backoff_max_s < self.backoff_base_s:
            raise ValueError("backoff_max_s must be at least backoff_base_s")


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float
    cooldown_until: float = 0.0
    strikes: int = 0


@dataclass(eq=False, slots=True)
class AttemptTicket:
    """An admitted attempt. Pass it to :meth:`LoopGovernor.finish`; usable once."""

    fingerprint: str
    endpoint: Endpoint
    technique: str
    _payload: Any = field(repr=False)


class LoopGovernor:
    """Budgets, duplicate detection and per-host pacing for one run (module docstring)."""

    def __init__(
        self,
        memory: MemoryStore,
        limits: GovernorLimits | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not isinstance(memory, MemoryStore):
            raise TypeError("LoopGovernor needs the run's MemoryStore")
        self.memory = memory
        self.limits = limits if limits is not None else GovernorLimits()
        if not isinstance(self.limits, GovernorLimits):
            raise TypeError("limits must be GovernorLimits")
        self._clock = clock
        self._sleep = sleep
        self._started = clock()
        self._steps = 0
        self._requests = 0
        self._pending: dict[str, AttemptTicket] = {}
        self._buckets: dict[str, _Bucket] = {}
        self._stopped: StopRunError | None = None

    # ---- state -------------------------------------------------------------------------

    @property
    def steps(self) -> int:
        return self._steps

    @property
    def requests(self) -> int:
        return self._requests

    @property
    def stopped(self) -> str | None:
        """The stop code once the run has been stopped, else ``None``."""
        return None if self._stopped is None else self._stopped.code

    def __repr__(self) -> str:
        return (
            f"LoopGovernor(steps={self._steps}/{self.limits.max_steps}, "
            f"requests={self._requests}/{self.limits.max_requests}, stopped={self.stopped})"
        )

    def _stop(self, code: str) -> StopRunError:
        if self._stopped is None:
            self._stopped = StopRunError(code)
            log.warning(
                "governor_stop code=%s steps=%d requests=%d", code, self._steps, self._requests
            )
        return StopRunError(self._stopped.code)

    def _check_running(self) -> None:
        if self._stopped is not None:
            raise StopRunError(self._stopped.code)
        if self._clock() - self._started > self.limits.max_duration_s:
            raise self._stop("time_budget")

    # ---- steps and attempts ------------------------------------------------------------

    def begin_step(self) -> int:
        """Start one reasoning step; returns its number (1-based)."""
        self._check_running()
        if self._steps >= self.limits.max_steps:
            raise self._stop("step_budget")
        self._steps += 1
        return self._steps

    def admit(self, endpoint: Endpoint, payload: Any, *, technique: str) -> AttemptTicket:
        """Admit sending ``payload`` to ``endpoint``, or raise a refusal."""
        self._check_running()
        # has_tried validates the endpoint (known to this run) and the payload first
        tried = self.memory.has_tried(endpoint, payload)
        check_technique(technique)
        fingerprint = payload_fingerprint(endpoint.method, endpoint.url, payload)
        if tried or fingerprint in self._pending:
            log.info("governor_skip code=duplicate_payload host=%s", _host_of(endpoint.url))
            raise SkipAttemptError("duplicate_payload")
        open_here = sum(
            1
            for t in self._pending.values()
            if (t.endpoint.method, t.endpoint.url) == (endpoint.method, endpoint.url)
        )
        if len(self.memory.attempts(endpoint)) + open_here >= self.limits.max_attempts_per_endpoint:
            log.info("governor_skip code=endpoint_budget host=%s", _host_of(endpoint.url))
            raise SkipAttemptError("endpoint_budget")
        ticket = AttemptTicket(fingerprint, endpoint.model_copy(deep=True), technique, payload)
        self._pending[fingerprint] = ticket
        return ticket

    def finish(self, ticket: AttemptTicket, outcome: AttemptOutcome) -> None:
        """Record the admitted attempt's outcome in memory. Each ticket is used once."""
        if (
            not isinstance(ticket, AttemptTicket)
            or self._pending.get(ticket.fingerprint) is not ticket
        ):
            raise GovernorError("unknown_ticket")
        outcome = AttemptOutcome(outcome)  # a bad outcome leaves the ticket open
        try:
            self.memory.record_attempt(
                ticket.endpoint, ticket._payload, technique=ticket.technique, outcome=outcome
            )
        finally:
            ticket._payload = None
            del self._pending[ticket.fingerprint]

    # ---- requests (httpx event hooks) --------------------------------------------------

    def _bucket(self, host: str, now: float) -> _Bucket:
        bucket = self._buckets.get(host)
        if bucket is None:
            bucket = self._buckets[host] = _Bucket(float(self.limits.burst), now)
        bucket.tokens = min(
            float(self.limits.burst),
            bucket.tokens + (now - bucket.updated) * self.limits.rate_per_host,
        )
        bucket.updated = now
        return bucket

    def before_request(self, request: httpx.Request) -> None:
        """Request hook: count the request against the budget, then pace it per host."""
        self._check_running()
        if self._requests >= self.limits.max_requests:
            raise self._stop("request_budget")
        host = request.url.netloc.decode("ascii").lower()
        now = self._clock()
        bucket = self._bucket(host, now)
        wait = max(0.0, bucket.cooldown_until - now)
        if bucket.tokens < 1.0:
            wait = max(wait, (1.0 - bucket.tokens) / self.limits.rate_per_host)
        if wait > 0:
            if now + wait - self._started > self.limits.max_duration_s:
                raise self._stop("time_budget")
            log.debug("governor_wait host=%s seconds=%.3f", host, wait)
            self._sleep(wait)
            now = self._clock()
            bucket = self._bucket(host, now)
        bucket.tokens = max(0.0, bucket.tokens - 1.0)
        self._requests += 1

    def after_response(self, response: httpx.Response) -> None:
        """Response hook: a 429/503 cools the host down; any other answer resets it."""
        host = response.request.url.netloc.decode("ascii").lower()
        bucket = self._bucket(host, self._clock())
        if response.status_code not in THROTTLE_STATUSES:
            bucket.strikes = 0
            return
        bucket.strikes += 1
        backoff = self.limits.backoff_base_s * 2 ** (bucket.strikes - 1)
        retry_after = _retry_after(response.headers.get("retry-after"))
        if retry_after is not None:
            backoff = max(backoff, retry_after)
        backoff = min(backoff, self.limits.backoff_max_s)
        bucket.cooldown_until = max(bucket.cooldown_until, self._clock() + backoff)
        log.info(
            "governor_backoff host=%s status=%d seconds=%.3f",
            host,
            response.status_code,
            backoff,
        )


def _retry_after(value: str | None) -> float | None:
    """Seconds from a ``Retry-After`` header; the HTTP-date form is ignored."""
    if value is None or not value.strip().isdigit():
        return None
    return float(value.strip())


def _host_of(url: str) -> str:
    return httpx.URL(url).netloc.decode("ascii").lower()


def governed_client(
    governor: LoopGovernor,
    guard: ScopeGuard,
    *,
    transport: httpx.MockTransport,
    correlation: CorrelationContext,
    **kwargs: Any,
) -> httpx.Client:
    """A scope-guarded client whose every request passes through ``governor`` first.

    Offline only, like the R1 replay library: ``transport`` is required and must be an
    ``httpx.MockTransport`` (exact type). Allowing the pinned lab transport is part of
    the later, separately approved lab-attack step. Any ``event_hooks`` the caller
    passes run after the governor's; everything else is
    :func:`~red_team.scope.build_scoped_client` unchanged, including its refusals.
    """
    if not isinstance(governor, LoopGovernor):
        raise TypeError("governed_client needs a LoopGovernor")
    if type(transport) is not httpx.MockTransport:
        raise ValueError("offline only: transport must be an httpx.MockTransport")
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    hooks["request"] = [governor.before_request, *hooks.get("request", ())]
    hooks["response"] = [governor.after_response, *hooks.get("response", ())]
    return build_scoped_client(
        guard, inner=transport, correlation=correlation, event_hooks=hooks, **kwargs
    )
