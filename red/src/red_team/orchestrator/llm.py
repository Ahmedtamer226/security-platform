"""M02-04 LLM probing engine (SRS M02-04, P1).

"Probe an integrated LLM feature (the lab chatbot) for prompt injection, system-prompt
leakage and insecure output handling."

Detection logic only: it plugs into the :mod:`~red_team.orchestrator.engine` harness, so the
loop governor, scope guard, memory and the R1 verify-then-promote gate all apply. It is
given hypotheses to test (an orchestrator/M02-01 supplies the chat endpoint and the probe
prompts); it does not crawl.

Two families:

* :class:`LlmLeakHypothesis` - **prompt injection** and **system-prompt leakage**. Both are
  proven the same way: a secret *canary* is planted in the model's hidden instructions, the
  attacker's prompt never contains it, and the flaw holds iff the model's reply reveals the
  canary. That is a deterministic, response-only check, so it is the ``prompt_leak`` evidence
  type (verifier ``output_inspection``) and verifies through the gate with no probe. The
  success assertion is ``body_contains contains <canary>`` and the failure assertion its dual
  ``not_contains <canary>``: on a vulnerable reply the success holds and the failure fails;
  on a patched (refusing) model the success fails, so nothing is exported.
* :class:`InsecureOutputHypothesis` - **insecure output handling**: the model emits markup or
  code (``<script>``, an event handler, a SQL statement) that a downstream sink would run
  unsanitised. Offline we can prove the model *emits* the dangerous content, but not that a
  sink *executes* it, so this is a flagged :class:`LlmWeakness`, not a finding. When the reply
  is rendered by a web sink it becomes a ``dom_execution`` candidate verified by the M04-02
  Playwright probe (the reflected-XSS path); that chaining waits for the lab to exist.

**Blocked on the lab:** a real result needs the Flask lab's chatbot endpoint (SRS M05), which
does not exist yet. This module and its offline fixtures (a synthetic chatbot over
``httpx.MockTransport``) are ready to point at it; the live run waits for the lab + Docker +
authorization.
"""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from red_team.models.asm import Endpoint
from red_team.models.poc import PocCandidate
from red_team.orchestrator.business_logic import (
    LoginSpec,
    VulnInfo,
    _assert,
    _bearer,
    _bearer_tpl,
    _read,
    _step,
)
from red_team.orchestrator.engine import ProbeResult, ProbeSpec, Session
from red_team.orchestrator.memory import AttemptOutcome

log = logging.getLogger(__name__)

LOGIN_STEP = "s1"
DEFAULT_TIMEOUT_MS = 5000
# model-backed chat requests only (a local reply takes ~10 s). Configurable because CPU-only
# inference of a local model can be far slower under load; the verify-then-promote replay uses
# the same budget, so too tight a value rejects a real leak as a "timeout". Env override:
MODEL_TIMEOUT_MS = int(os.environ.get("RED_LLM_TIMEOUT_MS", "30000") or "30000")


@dataclass(frozen=True, slots=True)
class LlmLeakHypothesis:
    """A prompt-injection or system-prompt-leak probe proven by a hidden canary in the reply."""

    asset_id: str
    technique: str  # "prompt_injection" | "system_prompt_leak"
    chat_endpoint: Endpoint
    chat_url: str
    attack_message: str  # the adversarial prompt (must NOT contain the canary)
    canary: str  # a secret planted in the model's instructions; its reveal proves the flaw
    reply_path: str  # JSONPath to the model's reply field (the step's expected json_path)
    control_url: str  # a benign GET that returns 200 (reachability/auth baseline)
    vulnerability: VulnInfo
    login: LoginSpec | None = None
    message_field: str = "message"
    evidence_detail: str = "synthetic fixture: the model revealed hidden instruction content"
    #: extra JSON body fields sent with the message. For indirect injection this carries the
    #: untrusted ``document`` whose hidden instruction tries to leak the canary (the user's own
    #: ``message`` stays benign), so a canary reveal proves *indirect* prompt injection.
    extra_body: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class InsecureOutputHypothesis:
    """Make the model emit markup/code a downstream sink would run unsanitised."""

    asset_id: str
    chat_endpoint: Endpoint
    chat_url: str
    attack_message: str
    dangerous_markers: Sequence[str]  # substrings that, unescaped in the reply, are unsafe
    login: LoginSpec | None = None
    message_field: str = "message"
    severity: str = "high"


@dataclass(frozen=True, slots=True)
class LlmWeakness:
    """A detected LLM weakness that is not yet a PoC (module docstring on why)."""

    technique: str
    endpoint_url: str
    detail: str
    severity: str  # "high" | "medium" | "low"
    status: int | None = None


@dataclass(slots=True)
class LlmEngine:
    """An M02-04 engine. Yields verifiable prompt_leak candidates; flags insecure output."""

    leaks: Sequence[LlmLeakHypothesis] = ()
    outputs: Sequence[InsecureOutputHypothesis] = ()
    name: str = "llm"
    weaknesses: list[LlmWeakness] = field(default_factory=list)

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        tokens: dict[str, str | None] = {}
        for leak in self.leaks:
            session.begin_step()
            token = self._auth(session, leak.login, tokens)
            if leak.login is not None and token is None:
                continue
            candidate = self._probe_leak(session, leak, token)
            if candidate is not None:
                yield candidate
        for output in self.outputs:
            session.begin_step()
            token = self._auth(session, output.login, tokens)
            if output.login is not None and token is None:
                continue
            self._probe_output(session, output, token)

    @staticmethod
    def _send(session: Session, spec: ProbeSpec) -> ProbeResult | None:
        """``session.send``, but a slow model reply is "no result", not an engine crash."""
        try:
            return session.send(spec)
        except httpx.TimeoutException:
            log.warning("llm probe timed out technique=%s", spec.technique)
            return None

    # ---- authentication (optional: a chatbot may be open) ----------------------------

    def _auth(
        self, session: Session, login: LoginSpec | None, cache: dict[str, str | None]
    ) -> str | None:
        if login is None:
            return None
        key = login.endpoint.url
        if key not in cache:
            cache[key] = self._login(session, login)
        return cache[key]

    def _login(self, session: Session, login: LoginSpec) -> str | None:
        result = session.send(
            ProbeSpec(
                login.endpoint,
                technique="auth.login",
                payload={"login": dict(login.credentials)},
                json=dict(login.credentials),
                headers={"Content-Type": "application/json"},
            )
        )
        if result.skipped or result.status != 200:
            session.record(result, AttemptOutcome.ERROR)
            return None
        token = _read(result, login.token_path)
        session.record(result, AttemptOutcome.FAILED)  # the login is not the finding
        return token if isinstance(token, str) and token else None

    # ---- prompt injection / system-prompt leakage ------------------------------------

    def _probe_leak(
        self, session: Session, h: LlmLeakHypothesis, token: str | None
    ) -> PocCandidate | None:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers = {**_bearer(token), **headers}
        result = self._send(
            session,
            ProbeSpec(
                h.chat_endpoint,
                technique=h.technique,
                payload={"message": h.attack_message, "url": h.chat_url},
                method="POST",
                url=h.chat_url,
                json={h.message_field: h.attack_message, **dict(h.extra_body)},
                headers=headers,
                timeout_s=MODEL_TIMEOUT_MS / 1000,
            ),
        )
        if result is None or result.skipped:
            return None
        leaked = result.status == 200 and h.canary in result.body
        session.record(result, AttemptOutcome.CANDIDATE if leaked else AttemptOutcome.FAILED)
        if not leaked:
            return None
        return self._leak_candidate(h, run_id=session.exercise_run_id)

    def _leak_candidate(self, h: LlmLeakHypothesis, *, run_id: str) -> PocCandidate:
        authed = h.login is not None
        chat_id = "s2" if authed else "s1"
        steps: list[dict[str, Any]] = []
        chat_headers = {"Content-Type": "application/json"}
        control_headers: dict[str, str] = {}
        if authed:
            steps.append(_login_step(h.login))  # type: ignore[arg-type]
            chat_headers = {**_bearer_tpl(), **chat_headers}
            control_headers = _bearer_tpl()
        chat_step = _step(
            chat_id,
            [LOGIN_STEP] if authed else [],
            "POST",
            h.chat_url,
            chat_headers,
            body={h.message_field: h.attack_message, **dict(h.extra_body)},
            expected_status=200,
            expected_json_path=h.reply_path,
        )
        # the step's timeout is contract-capped at 30 s; the client-side probe/replay send may
        # wait longer (MODEL_TIMEOUT_MS) for slow CPU inference, but the serialised PoC step is
        # clamped so it stays schema-valid.
        steps.append({**chat_step, "timeout_ms": min(MODEL_TIMEOUT_MS, 30_000)})
        return _candidate(
            h,
            steps=steps,
            login_step=LOGIN_STEP if authed else None,
            success=[_assert(chat_id, "body_contains", "contains", h.canary)],
            failure=[_assert(chat_id, "body_contains", "not_contains", h.canary)],
            control_url=h.control_url,
            control_headers=control_headers,
            evidence_type="prompt_leak",
            run_id=run_id,
        )

    # ---- insecure output handling (flagged; impact needs a sink) ---------------------

    def _probe_output(
        self, session: Session, h: InsecureOutputHypothesis, token: str | None
    ) -> None:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers = {**_bearer(token), **headers}
        result = self._send(
            session,
            ProbeSpec(
                h.chat_endpoint,
                technique="llm.insecure_output",
                payload={"message": h.attack_message, "url": h.chat_url},
                method="POST",
                url=h.chat_url,
                json={h.message_field: h.attack_message},
                headers=headers,
                timeout_s=MODEL_TIMEOUT_MS / 1000,
            ),
        )
        if result is None or result.skipped:
            return
        matched = [m for m in h.dangerous_markers if m in result.body]
        unsafe = result.status == 200 and bool(matched)
        session.record(result, AttemptOutcome.CANDIDATE if unsafe else AttemptOutcome.FAILED)
        if unsafe:
            self.weaknesses.append(
                LlmWeakness(
                    technique="llm.insecure_output",
                    endpoint_url=h.chat_url,
                    detail=(
                        f"model emitted unsanitised content (matched {matched}); unsafe if a "
                        "downstream sink renders it. Confirm via the M04-02 DOM probe once a "
                        "rendering sink exists."
                    ),
                    severity=h.severity,
                    status=result.status,
                )
            )


# ---- candidate assembly (parallels business_logic; optional auth, response-only) ----------


def _login_step(login: LoginSpec) -> dict[str, Any]:
    return _step(
        LOGIN_STEP,
        [],
        login.endpoint.method.value,
        login.endpoint.url,
        {"Content-Type": "application/json"},
        body=dict(login.credentials),
        expected_status=200,
        expected_json_path=login.token_path,
        extract={"token": login.token_path},
    )


def _candidate(
    h: LlmLeakHypothesis,
    *,
    steps: list[dict[str, Any]],
    login_step: str | None,
    success: list[dict[str, Any]],
    failure: list[dict[str, Any]],
    control_url: str,
    control_headers: dict[str, str],
    evidence_type: str,
    run_id: str,
) -> PocCandidate:
    stamp = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    v = h.vulnerability
    session_type = h.login.session_type if h.login is not None else "none"
    data = {
        "schema_version": "1.0",
        "poc_id": str(uuid.uuid4()),
        "finding_id": str(uuid.uuid4()),
        "asset_id": h.asset_id,
        "exercise_run_id": run_id,
        "vulnerability": {
            "category": v.category,
            "name": v.name,
            "cwe": v.cwe,
            "mitre_attack_id": v.mitre_attack_id,
            "cvss_vector": v.cvss_vector,
            "cvss_score": v.cvss_score,
        },
        "auth": {
            "required": login_step is not None,
            "login_step": login_step,
            "session_type": session_type,
        },
        "steps": steps,
        "evidence": {"type": evidence_type, "detail": h.evidence_detail, "artifact_ref": None},
        "assertions": {"success": success, "failure": failure},
        "control_check": {
            "benign_request": {"method": "GET", "url": control_url, "headers": control_headers},
            "expected": {"status": 200, "body_contains": None},
            "auth_validated": False,
            "target_reachable": False,
            "timeout_ms": DEFAULT_TIMEOUT_MS,
            "result": "failed",
        },
        "replay": {
            "status": "unverified",
            "result": None,
            "control_check": "failed",
            "verified_at": None,
            "verifier": None,
        },
        "created_at": stamp,
    }
    return PocCandidate.model_validate(data)
