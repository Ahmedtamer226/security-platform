"""Advisory attack planner: an optional local LLM reorders the generated hypotheses (A-03).

The **A-03 boundary** is the whole point of this module. The LLM is a *planner only*: it never
decides whether a vulnerability exists -- that stays the deterministic R1 gate (M04-03) -- and
it cannot introduce an attack of its own. Its answer is accepted only when it is an exact
reordering of the hypotheses M02-01 already generated; anything else is discarded. A timeout,
an unreachable server, a malformed answer or a non-permutation all fall back to the
deterministic order, so the planner is fully functional with no LLM at all (the offline
default).

The LLM runs on a local Ollama (``qwen2.5:3b``) over ``localhost`` with a 120 s ceiling. Every
call appends exactly one JSON line to the usage log (``llm-usage/red.jsonl``): the model,
latency and outcome, never a request URL, payload, secret or anything asset-identifying. The
prompt the model sees carries only opaque item ids, a family name, a generic technique label
and a CVSS number -- no target host, no credentials.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from red_team.orchestrator.hypotheses import HypothesisPlan

log = logging.getLogger(__name__)

OLLAMA_GENERATE_PATH = "/api/generate"
DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_BASE_URL = "http://localhost:11434"
PLAN_TIMEOUT_S = 120.0
#: the families, in the deterministic tie-break order (most-impactful classes first)
_FAMILY_ORDER = ("business_logic", "api_mobile", "web_session", "llm")


@dataclass(frozen=True, slots=True)
class OllamaSettings:
    """How to reach the local model. Disabled or unreachable -> deterministic planning."""

    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    timeout_s: float = PLAN_TIMEOUT_S
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class PlanItem:
    """One hypothesis, described for ordering. Only id/family/technique/cvss reach the LLM."""

    id: str
    family: str
    technique: str
    cvss: float
    hypothesis: Any  # the original hypothesis object; never serialised to the model


@dataclass(frozen=True, slots=True)
class PlanResult:
    """The chosen order and where it came from."""

    items: tuple[PlanItem, ...]
    source: str  # "llm" | "fallback"
    outcome: str  # ok | timeout | unreachable | invalid_json | not_permutation | empty | disabled
    rationale: str = ""

    @property
    def hypotheses(self) -> tuple[Any, ...]:
        return tuple(item.hypothesis for item in self.items)


class AttackPlanner:
    """Orders a :class:`HypothesisPlan`; consults the LLM when enabled, else deterministic."""

    def __init__(
        self,
        settings: OllamaSettings | None = None,
        *,
        usage_log: Path,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._settings = settings or OllamaSettings()
        self._usage_log = Path(usage_log)
        self._transport = transport
        self._clock = clock
        self._now = now

    def order(self, plan: HypothesisPlan) -> PlanResult:
        items = _flatten(plan)
        fallback = tuple(_deterministic_order(items))
        if not items:
            return self._record(fallback, "fallback", "empty", latency_ms=0)
        if not self._settings.enabled:
            return self._record(fallback, "fallback", "disabled", latency_ms=0)

        start = self._clock()
        try:
            raw = self._generate(_prompt(items, self._settings.model))
        except httpx.TimeoutException:
            return self._record(fallback, "fallback", "timeout", latency_ms=self._ms(start))
        except (httpx.HTTPError, json.JSONDecodeError):
            # connection refused, a non-2xx status, or a non-JSON envelope: treat the model
            # as unavailable and plan deterministically (TimeoutException is handled above)
            return self._record(fallback, "fallback", "unreachable", latency_ms=self._ms(start))

        latency = self._ms(start)
        order_ids, rationale, parse_outcome = _parse(raw)
        if parse_outcome != "ok":
            return self._record(fallback, "fallback", parse_outcome, latency_ms=latency)
        ordered = _reorder(items, order_ids)
        if ordered is None:
            return self._record(fallback, "fallback", "not_permutation", latency_ms=latency)
        return self._record(tuple(ordered), "llm", "ok", latency_ms=latency, rationale=rationale)

    # ---- the live call (skipped entirely in the offline/disabled path) ----------------

    def _generate(self, prompt: str) -> str:
        """POST one non-streaming generate to Ollama and return the model's raw text."""
        with httpx.Client(
            base_url=self._settings.base_url,
            transport=self._transport,
            timeout=httpx.Timeout(self._settings.timeout_s),
            trust_env=False,
        ) as client:
            response = client.post(
                OLLAMA_GENERATE_PATH,
                json={
                    "model": self._settings.model,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                    "options": {"temperature": 0},
                },
            )
            response.raise_for_status()
            return str(response.json().get("response", ""))

    # ---- usage log + helpers ----------------------------------------------------------

    def _ms(self, start: float) -> int:
        return max(0, round((self._clock() - start) * 1000))

    def _record(
        self,
        items: tuple[PlanItem, ...],
        source: str,
        outcome: str,
        *,
        latency_ms: int,
        rationale: str = "",
    ) -> PlanResult:
        line = {
            "ts": self._now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "service": "red",
            "component": "attack-planner",
            "model": self._settings.model,
            "call_id": uuid.uuid4().hex,
            "latency_ms": latency_ms,
            "n_items": len(items),
            "source": source,
            "outcome": outcome,
        }
        try:
            self._usage_log.parent.mkdir(parents=True, exist_ok=True)
            with self._usage_log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line) + "\n")
        except OSError as exc:  # logging must never break planning
            log.warning("llm usage log write failed: %s", exc)
        log.info("attack_planner source=%s outcome=%s latency_ms=%d", source, outcome, latency_ms)
        return PlanResult(items, source, outcome, rationale)


# ---- flattening + deterministic order (pure) ------------------------------------------


def _flatten(plan: HypothesisPlan) -> list[PlanItem]:
    items: list[PlanItem] = []
    for family in _FAMILY_ORDER:
        for index, hypothesis in enumerate(getattr(plan, family)):
            technique, cvss = _describe(hypothesis)
            items.append(PlanItem(f"{family}-{index}", family, technique, cvss, hypothesis))
    return items


def _describe(hypothesis: Any) -> tuple[str, float]:
    """A generic technique label and CVSS for one hypothesis (safe to show the model)."""
    vuln = getattr(hypothesis, "vulnerability", None)
    technique = getattr(hypothesis, "technique", None)
    if technique is None and vuln is not None:
        technique = getattr(vuln, "name", None)
    cvss = float(getattr(vuln, "cvss_score", 0.0)) if vuln is not None else 0.0
    return technique or type(hypothesis).__name__, cvss


def _deterministic_order(items: Sequence[PlanItem]) -> list[PlanItem]:
    """CVSS first (higher is more urgent), then the family order, then generation order."""
    rank = {family: i for i, family in enumerate(_FAMILY_ORDER)}
    return sorted(
        items,
        key=lambda it: (-it.cvss, rank.get(it.family, len(rank)), it.id),
    )


# ---- prompt + parse (pure) ------------------------------------------------------------


def _prompt(items: Sequence[PlanItem], model: str) -> str:
    lines = [
        f"- {it.id}: family={it.family} technique={it.technique} cvss={it.cvss}" for it in items
    ]
    ids = [it.id for it in items]
    return (
        "You are an attack-planning assistant for an authorised, isolated security lab. "
        "Given these candidate test hypotheses, propose the order to attempt them, most "
        "promising first. You may only reorder; do not invent, merge or drop any item.\n\n"
        + "\n".join(lines)
        + "\n\nReturn a JSON object exactly like "
        '{"order": [<ids in your chosen order>], "rationale": "<one short sentence>"}. '
        f"The 'order' array must be a permutation of these ids, each exactly once: {ids}."
    )


def _parse(raw: str) -> tuple[list[str], str, str]:
    """Return (order_ids, rationale, outcome). outcome is 'ok' or a failure reason."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return [], "", "invalid_json"
    if not isinstance(data, dict) or not isinstance(data.get("order"), list):
        return [], "", "invalid_json"
    order = [x for x in data["order"] if isinstance(x, str)]
    rationale = data.get("rationale", "")
    return order, (rationale if isinstance(rationale, str) else "")[:300], "ok"


def _reorder(items: Sequence[PlanItem], order_ids: Sequence[str]) -> list[PlanItem] | None:
    """Apply the LLM order iff it is an exact permutation of the item ids; else None."""
    by_id = {it.id: it for it in items}
    if len(order_ids) != len(by_id) or set(order_ids) != set(by_id):
        return None
    return [by_id[i] for i in order_ids]


__all__ = [
    "AttackPlanner",
    "OllamaSettings",
    "PlanItem",
    "PlanResult",
    "PLAN_TIMEOUT_S",
    "DEFAULT_MODEL",
]
