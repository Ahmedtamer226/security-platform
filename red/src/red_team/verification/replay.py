"""Deterministic PoC replay engine (R1: M04-02/03 foundation, STD s.5).

``replay(poc, guard=..., transport=...)`` runs a PoC's steps, evaluates its structured
assertions and control check, and returns one of the three shared outcomes. Red uses
it to verify candidates; Blue (M07-04) will use the same code to retest after a
virtual patch, so the two teams can never disagree on what "patched" means.

**Offline only (R1).** ``transport`` is required and must be an ``httpx.MockTransport``
(exact type). There is no default transport, so no call can reach a real network
through this module. Turning on the pinned lab transport is a later milestone that
needs explicit approval. A mock's own handler is caller code and is trusted.

**Order of work**

1. :func:`plan_replay` re-validates the PoC independently of the model (step order,
   placeholder references, placeholder positions, assertion meanings, JSONPaths).
   Any problem raises :class:`ReplayPlanError` before a single request.
2. Pre-flight: every step URL and the control URL are checked by the scope guard.
   A refusal returns ``inconclusive`` (``scope_refused:<reason>``) with nothing sent.
3. Steps run in their listed order, which the plan has proved is a valid dependency
   order, through :func:`~red_team.scope.build_scoped_client` only, at stage
   ``verify``. The scoped transport checks every request again, so a DNS change
   between pre-flight and send is still refused.
4. The control check's benign request runs last.
5. The outcome rule (STD s.5) is applied.

**Outcome rule**

* ``vulnerable``: every success assertion holds, every failure assertion fails, and
  the control check passes;
* ``patched``: at least one success assertion fails and the control check passes;
* ``inconclusive``: everything else. That includes a scope refusal, a timeout, a
  transport error, the deadline, an oversized response, a failed setup or login step,
  a failed extraction, an unsafe header value, an unexpected 5xx or 429 on a non-setup
  step (``unexpected_response``), a failed control check, any ``UNKNOWN`` verdict
  (``evidence_unavailable``), and success and failure signals that both fire
  (``contradictory_evidence``).

A step that other steps depend on, the login step, and every step the control check
draws values from are *setup* steps: their ``expected`` must hold, or the replay is
``inconclusive`` (``auth_failed`` for the login step, ``setup_failed`` otherwise). Any
other step that answers 5xx or 429 when its ``expected`` status is different stops the
replay as ``unexpected_response``: a broken or throttled server proves nothing either way.

**Open team decision (401 on an attack step).** STD s.5 lists "auth failure" as
``inconclusive``, but the shared ``poc_chain_idor.json`` lists ``status eq 401`` on its
attack step as a *failure* (patched) assertion. Until the team decides, a 401 on a
non-setup step is evaluated by the PoC's assertions like any other status, so that
fixture gives ``patched``. A failed *login* step is always ``auth_failed``.

**Bounds** (all injectable for tests): each step's ``timeout_ms``,
:data:`DEFAULT_DEADLINE_S` for the whole replay (also checked while a body streams),
:data:`MAX_RESPONSE_BYTES` per response. Redirects are never followed: a 3xx is the
step's response.

**Nothing sensitive leaves the engine.** Extracted values may be secrets and nothing
in the shared contract marks one as safe, so they are allowed in headers and bodies
only, never in a URL: ``httpx`` and the scope guard both log request URLs. A value
placed in a header must be printable ASCII. :class:`ReplayOutcome` carries step IDs,
status codes, timings and fixed reason codes, never a URL, header, body or value.
Extracted values go into the caller's
:class:`~red_team.reporting.secrets.SecretStore`. The single log line has the
PoC ID, result and reason code only.

**Provenance.** Each outcome returned by :func:`replay` is registered by identity,
with a snapshot of its fields. :func:`is_issued` is true only for that same object,
unchanged; a hand-built, copied, ``dataclasses.replace``-d or mutated outcome is not.
This is an application-level invariant against misuse inside the process, not a
cryptographic guarantee.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import time
import weakref
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

import httpx

from red_team.models.poc import (
    EVIDENCE_VERIFIER,
    PLACEHOLDER_RE,
    AssertionSubject,
    CheckResult,
    PocBase,
    PocStep,
    ReplayResult,
    Verifier,
)
from red_team.reporting.secrets import SecretStore
from red_team.scope import (
    AttackStage,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
    build_scoped_client,
    require_replay_transport,
)
from red_team.verification.assertions import (
    AssertionSpecError,
    Exchange,
    ParsedResponse,
    Verdict,
    check_supported,
    evaluate_assertion,
    parsed,
)
from red_team.verification.jsonpath import MISSING, JsonPathError, evaluate, parse_json_path
from red_team.verification.placeholders import (
    PlaceholderError,
    extract_values,
    render_body,
    render_headers,
    render_url,
)
from red_team.verification.probes import (
    EvidenceProbe,
    NoEvidenceProbe,
    Observation,
    ResponseView,
)

log = logging.getLogger(__name__)

DEFAULT_DEADLINE_S: Final = 60.0
MAX_RESPONSE_BYTES: Final = 2_097_152  # 2 MiB per response
TOO_MANY_REQUESTS: Final = 429


class ReplayPlanError(ValueError):
    """The PoC cannot be replayed as written; nothing was sent."""


class Reason(StrEnum):
    """Why a replay is ``inconclusive`` (``scope_refused`` is followed by ``:<reason>``)."""

    SCOPE_REFUSED = "scope_refused"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    DEADLINE = "deadline"
    TOO_LARGE = "too_large"
    AUTH_FAILED = "auth_failed"
    SETUP_FAILED = "setup_failed"
    EXTRACTION_FAILED = "extraction_failed"
    PLACEHOLDER_MISSING = "placeholder_missing"
    UNSAFE_HEADER_VALUE = "unsafe_header_value"
    UNEXPECTED_RESPONSE = "unexpected_response"
    CONTROL_CHECK_FAILED = "control_check_failed"
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"
    CONTRADICTORY_EVIDENCE = "contradictory_evidence"


@dataclass(frozen=True, slots=True)
class StepRecord:
    step_id: str
    status: int | None
    elapsed_ms: float | None
    expected_met: bool | None


@dataclass(frozen=True, slots=True, weakref_slot=True)
class ReplayOutcome:
    """The result of one replay. Safe to log and store: no URL, header, body or value.

    Only outcomes returned by :func:`replay` are accepted by promotion (see
    :func:`is_issued`); constructing one by hand gives an object promotion refuses.
    """

    poc_id: str
    poc_digest: str
    result: ReplayResult
    control_check: CheckResult
    auth_validated: bool
    target_reachable: bool
    reason: str | None
    steps: tuple[StepRecord, ...]
    success: tuple[Verdict, ...]
    failure: tuple[Verdict, ...]
    #: Set only when a success ``evidence_observed`` assertion held on an OBSERVED answer
    #: from a probe whose verifier matches the PoC's evidence type.
    evidence_verifier: Verifier | None


# id(outcome) -> (weak reference to that object, its field values when issued)
_ISSUED: dict[int, tuple[weakref.ref[ReplayOutcome], tuple[Any, ...]]] = {}


def _issue(outcome: ReplayOutcome) -> ReplayOutcome:
    key = id(outcome)

    def forget(ref: weakref.ref[ReplayOutcome]) -> None:
        entry = _ISSUED.get(key)
        if entry is not None and entry[0] is ref:
            del _ISSUED[key]

    _ISSUED[key] = (weakref.ref(outcome, forget), dataclasses.astuple(outcome))
    return outcome


def is_issued(outcome: object) -> bool:
    """True only for an outcome :func:`replay` returned, unchanged and not yet retired."""
    entry = _ISSUED.get(id(outcome))
    return (
        entry is not None and entry[0]() is outcome and dataclasses.astuple(outcome) == entry[1]  # type: ignore[call-overload]
    )


def retire(outcome: ReplayOutcome) -> None:
    """Withdraw ``outcome`` so it cannot be used again (promotion uses each one once)."""
    if is_issued(outcome):
        del _ISSUED[id(outcome)]


def poc_digest(poc: PocBase) -> str:
    """SHA-256 of what a replay executes and checks.

    The replay status, the control-check result flags and ``created_at`` are left
    out, because promotion changes exactly those. A candidate and the verified PoC
    promoted from it therefore have the same digest.
    """
    data = poc.model_dump(
        mode="json",
        exclude={
            "replay": True,
            "created_at": True,
            "control_check": {"result", "auth_validated", "target_reachable"},
        },
    )
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---- plan --------------------------------------------------------------------------------


def _placeholders(texts: Iterable[str]) -> set[tuple[str, str]]:
    return {(m[1], m[2]) for text in texts for m in PLACEHOLDER_RE.finditer(text)}


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _no_url_placeholders(where: str, url: str) -> None:
    if PLACEHOLDER_RE.search(url) or "{{" in url:
        raise ReplayPlanError(
            f"{where}: placeholders are not allowed in URLs (extracted values may be "
            "secrets, and request URLs are logged)"
        )


def _paths(step: PocStep) -> Iterable[str]:
    yield from step.extract.values()
    if step.expected.json_path is not None:
        yield step.expected.json_path


def plan_replay(poc: PocBase) -> None:
    """Re-validate ``poc`` for replay; raise :class:`ReplayPlanError` on any problem.

    Independent of the model's own validators, so a PoC changed after validation
    (lists mutated in place, for example) is still refused before any request.
    """
    if not isinstance(poc, PocBase):
        raise TypeError("replay needs a PocReplay or PocCandidate")
    seen: dict[str, PocStep] = {}
    for step in poc.steps:
        if step.step_id in seen:
            raise ReplayPlanError(f"duplicate step {step.step_id}")
        for dep in step.depends_on:
            if dep not in seen:
                raise ReplayPlanError(f"step {step.step_id} depends on {dep}, not an earlier step")
        _no_url_placeholders(f"step {step.step_id}", step.url)
        texts = [*step.headers.values(), *_strings(step.body)]
        for ref, name in sorted(_placeholders(texts)):
            if ref not in step.depends_on or name not in seen[ref].extract:
                raise ReplayPlanError(
                    f"step {step.step_id}: placeholder {ref}.{name} is not extracted by "
                    "a step it depends on"
                )
        for path in _paths(step):
            try:
                parse_json_path(path)
            except JsonPathError as exc:
                raise ReplayPlanError(f"step {step.step_id}: {exc}") from None
        seen[step.step_id] = step
    if poc.auth.login_step is not None and poc.auth.login_step not in seen:
        raise ReplayPlanError(f"auth.login_step {poc.auth.login_step} is not a step")
    benign = poc.control_check.benign_request
    _no_url_placeholders("control check", benign.url)
    for ref, name in sorted(_placeholders(benign.headers.values())):
        if ref not in seen or name not in seen[ref].extract:
            raise ReplayPlanError(f"control check: placeholder {ref}.{name} is not extracted")
    for assertion in (*poc.assertions.success, *poc.assertions.failure):
        if assertion.step_id not in seen:
            raise ReplayPlanError(f"assertion names {assertion.step_id}, which is not a step")
        try:
            check_supported(assertion)
        except AssertionSpecError as exc:
            raise ReplayPlanError(str(exc)) from None


def _setup_steps(poc: PocBase) -> set[str]:
    setup = {dep for step in poc.steps for dep in step.depends_on}
    if poc.auth.login_step is not None:
        setup.add(poc.auth.login_step)
    benign = poc.control_check.benign_request
    setup |= {ref for ref, _ in _placeholders(benign.headers.values())}
    return setup


# ---- execution ---------------------------------------------------------------------------


class _Stop(Exception):  # noqa: N818 - internal control flow, never escapes this module
    def __init__(self, reason: str) -> None:
        self.reason = reason


class _Runner:
    def __init__(
        self,
        client: httpx.Client,
        clock: Callable[[], float],
        deadline_s: float,
        max_bytes: int,
    ) -> None:
        self._client = client
        self._clock = clock
        self._end = clock() + deadline_s
        self._max_bytes = max_bytes

    def send(
        self,
        step_id: str,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Any,
        timeout_ms: int,
    ) -> Exchange:
        if self._clock() > self._end:
            raise _Stop(Reason.DEADLINE)
        kwargs: dict[str, Any] = {"headers": headers, "timeout": timeout_ms / 1000}
        if isinstance(body, dict):
            kwargs["json"] = body
        elif isinstance(body, str):
            kwargs["content"] = body.encode("utf-8")
        start = self._clock()
        try:
            with self._client.stream(method, url, **kwargs) as response:
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self._max_bytes:
                        raise _Stop(Reason.TOO_LARGE)
                    if self._clock() > self._end:
                        raise _Stop(Reason.DEADLINE)
                    chunks.append(chunk)
                status = response.status_code
                headers = {k.lower(): v for k, v in response.headers.items()}
        except OutOfScopeError as exc:
            raise _Stop(f"{Reason.SCOPE_REFUSED}:{exc.decision.reason.value}") from None
        except httpx.TimeoutException:
            raise _Stop(Reason.TIMEOUT) from None
        except (httpx.HTTPError, httpx.InvalidURL):
            raise _Stop(Reason.UNAVAILABLE) from None
        except UnicodeError:
            # a header httpx cannot encode; the error object would hold the whole value
            raise _Stop(Reason.UNSAFE_HEADER_VALUE) from None
        if self._clock() > self._end:
            raise _Stop(Reason.DEADLINE)
        return Exchange(step_id, status, b"".join(chunks), (self._clock() - start) * 1000, headers)


def _render(
    url: str, headers: dict[str, str], body: Any, values: dict[tuple[str, str], str]
) -> tuple[str, dict[str, str], Any]:
    try:
        return render_url(url, values), render_headers(headers, values), render_body(body, values)
    except PlaceholderError as exc:
        raise _Stop(exc.code) from None


def _expected_met(step: PocStep, response: ParsedResponse) -> bool:
    expected = step.expected
    if response.exchange.status != expected.status:
        return False
    if expected.body_contains is not None and expected.body_contains not in response.text:
        return False
    if expected.json_path is not None:
        document = response.document
        if document is MISSING or evaluate(document, expected.json_path) is MISSING:
            return False
    return True


def _unexpected(step: PocStep, status: int) -> bool:
    """A server error or throttling the step did not expect: proves nothing either way."""
    return (status >= 500 or status == TOO_MANY_REQUESTS) and status != step.expected.status


def _observe(
    probe: EvidenceProbe, poc: PocBase, step: PocStep, url: str, exchange: Exchange
) -> Observation:
    if probe.verifier is None or probe.verifier is not EVIDENCE_VERIFIER[poc.evidence.type]:
        return Observation.UNAVAILABLE  # a probe may only answer for its own evidence type
    view = ResponseView(
        step.step_id, step.method.value, url, exchange.status, exchange.body, exchange.elapsed_ms,
        exchange.headers,
    )
    try:
        answer = probe.observe(poc.evidence.type, view)
    except Exception:  # noqa: BLE001 - a failing probe is "no proof", never a crash
        return Observation.UNAVAILABLE
    return answer if isinstance(answer, Observation) else Observation.UNAVAILABLE


def replay(
    poc: PocBase,
    *,
    guard: ScopeGuard,
    transport: httpx.MockTransport,
    probe: EvidenceProbe | None = None,
    secrets: SecretStore | None = None,
    exercise_run_id: str | None = None,
    clock: Callable[[], float] = time.monotonic,
    deadline_s: float = DEFAULT_DEADLINE_S,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    live: bool = False,
) -> ReplayOutcome:
    """Replay ``poc`` and return its outcome (see the module docstring).

    ``transport`` is the scoped client's inner transport: by default an
    ``httpx.MockTransport`` (R1 is offline). ``live=True`` additionally allows a
    :class:`~red_team.scope.PinnedHTTPTransport`, the scope-guarded lab transport -- the
    separately approved lab-attack path. Either way every request URL is scope-checked
    here first, and the scoped client vets every request and pins every connect, so a
    live replay still cannot reach a target the guard did not allow. ``exercise_run_id``
    defaults to the PoC's own (Blue passes its active exercise). Pass the run's ``secrets``
    store so the export guard later knows every extracted value.
    """
    require_replay_transport(transport, live=live)
    plan_replay(poc)
    probe = probe if probe is not None else NoEvidenceProbe()
    secrets = secrets if secrets is not None else SecretStore()
    digest = poc_digest(poc)
    records: list[StepRecord] = []

    def finish(
        result: ReplayResult,
        reason: str | None,
        *,
        control: CheckResult = CheckResult.FAILED,
        auth_ok: bool = False,
        reachable: bool = False,
        success: tuple[Verdict, ...] = (),
        failure: tuple[Verdict, ...] = (),
        evidence_verifier: Verifier | None = None,
    ) -> ReplayOutcome:
        outcome = ReplayOutcome(
            str(poc.poc_id),
            digest,
            result,
            control,
            auth_ok,
            reachable,
            reason,
            tuple(records),
            success,
            failure,
            evidence_verifier,
        )
        log.info(
            "poc_replay poc_id=%s result=%s reason=%s steps=%d",
            outcome.poc_id,
            result.value,
            reason,
            len(records),
        )
        return _issue(outcome)

    for url in poc.request_urls():
        decision = guard.check(url)
        if not decision.allowed:
            return finish(
                ReplayResult.INCONCLUSIVE, f"{Reason.SCOPE_REFUSED}:{decision.reason.value}"
            )

    correlation = CorrelationContext(
        exercise_run_id or str(poc.exercise_run_id), AttackStage.VERIFY
    )
    setup = _setup_steps(poc)
    values: dict[tuple[str, str], str] = {}
    responses: dict[str, ParsedResponse] = {}
    evidence: dict[str, Observation] = {}
    needs_probe = {
        a.step_id
        for a in poc.assertions.success + poc.assertions.failure
        if a.subject is AssertionSubject.EVIDENCE_OBSERVED
    }
    login_ok = not poc.auth.required
    with build_scoped_client(
        guard, transport, correlation=correlation, follow_redirects=False
    ) as client:
        runner = _Runner(client, clock, deadline_s, max_response_bytes)
        try:
            for step in poc.steps:
                url, headers, body = _render(step.url, step.headers, step.body, values)
                exchange = runner.send(
                    step.step_id, step.method.value, url, headers, body, step.timeout_ms
                )
                response = parsed(exchange)
                responses[step.step_id] = response
                met = _expected_met(step, response)
                records.append(StepRecord(step.step_id, exchange.status, exchange.elapsed_ms, met))
                if step.step_id in setup and not met:
                    login = step.step_id == poc.auth.login_step
                    raise _Stop(Reason.AUTH_FAILED if login else Reason.SETUP_FAILED)
                if _unexpected(step, exchange.status):
                    raise _Stop(Reason.UNEXPECTED_RESPONSE)
                if step.step_id == poc.auth.login_step:
                    login_ok = True
                if step.extract:
                    document = response.document
                    try:
                        found = extract_values(step, document, secrets)
                    except PlaceholderError as exc:
                        raise _Stop(exc.code) from None
                    values.update({(step.step_id, k): v for k, v in found.items()})
                if step.step_id in needs_probe:
                    evidence[step.step_id] = _observe(probe, poc, step, url, exchange)

            control = poc.control_check
            benign = control.benign_request
            benign_url, benign_headers, _ = _render(benign.url, benign.headers, None, values)
            try:
                check = parsed(
                    runner.send(
                        "control",
                        benign.method.value,
                        benign_url,
                        benign_headers,
                        None,
                        control.timeout_ms,
                    )
                )
            except _Stop as stop:
                if stop.reason.startswith(Reason.SCOPE_REFUSED):
                    raise
                return finish(
                    ReplayResult.INCONCLUSIVE, Reason.CONTROL_CHECK_FAILED, auth_ok=login_ok
                )
        except _Stop as stop:
            return finish(ReplayResult.INCONCLUSIVE, stop.reason, auth_ok=login_ok)

    expected = control.expected
    control_ok = check.exchange.status == expected.status and (
        expected.body_contains is None or expected.body_contains in check.text
    )
    if not control_ok:
        return finish(
            ReplayResult.INCONCLUSIVE, Reason.CONTROL_CHECK_FAILED, auth_ok=login_ok, reachable=True
        )

    def verdicts(items: Iterable[Any]) -> tuple[Verdict, ...]:
        return tuple(
            evaluate_assertion(a, responses.get(a.step_id), evidence.get(a.step_id)) for a in items
        )

    success = verdicts(poc.assertions.success)
    failure = verdicts(poc.assertions.failure)
    passed = {"control": CheckResult.PASSED, "auth_ok": True, "reachable": True}
    if Verdict.UNKNOWN in success:
        # after a full run, only an unavailable evidence probe leaves a verdict unknown
        reason = Reason.EVIDENCE_UNAVAILABLE
        return finish(ReplayResult.INCONCLUSIVE, reason, success=success, failure=failure, **passed)
    if any(v is not Verdict.HOLDS for v in success):
        return finish(ReplayResult.PATCHED, None, success=success, failure=failure, **passed)
    # every success signal fired: the failure signals must all be known to be quiet
    if Verdict.HOLDS in failure:
        reason = Reason.CONTRADICTORY_EVIDENCE
        return finish(ReplayResult.INCONCLUSIVE, reason, success=success, failure=failure, **passed)
    if Verdict.UNKNOWN in failure:
        reason = Reason.EVIDENCE_UNAVAILABLE
        return finish(ReplayResult.INCONCLUSIVE, reason, success=success, failure=failure, **passed)
    observed = any(
        a.subject is AssertionSubject.EVIDENCE_OBSERVED
        and a.value is True
        and evidence.get(a.step_id) is Observation.OBSERVED
        for a in poc.assertions.success
    )
    return finish(
        ReplayResult.VULNERABLE,
        None,
        success=success,
        failure=failure,
        evidence_verifier=probe.verifier if observed else None,
        **passed,
    )
