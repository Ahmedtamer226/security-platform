"""Advisory attack planner (A-03) - offline. A stubbed Ollama transport stands in for the
local model: no server, no sockets. The planner must reorder only when the model returns an
exact permutation, fall back on every failure, and log one usage line per call that carries
no target, payload or secret."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from red_team.orchestrator.hypotheses import HypothesisPlan
from red_team.orchestrator.planner import (
    DEFAULT_MODEL,
    AttackPlanner,
    OllamaSettings,
    _describe,
    _deterministic_order,
    _flatten,
)


def hyp(technique: str, cvss: float) -> SimpleNamespace:
    return SimpleNamespace(
        technique=technique, vulnerability=SimpleNamespace(cvss_score=cvss, name=technique)
    )


def sample_plan() -> HypothesisPlan:
    return HypothesisPlan(
        business_logic=(hyp("bola.horizontal", 6.5),),
        web_session=(hyp("xss.reflected", 6.1), hyp("ssrf.oob", 8.5)),
    )


def ollama_reply(order: list[str], rationale: str = "most impactful first") -> httpx.Response:
    body = json.dumps({"order": order, "rationale": rationale})
    return httpx.Response(200, json={"response": body, "done": True})


class Server:
    """A scripted Ollama: records each request, returns/raises the next reply."""

    def __init__(self, reply: httpx.Response | Exception) -> None:
        self.reply = reply
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def planner(tmp_path, reply: httpx.Response | Exception | None = None, **settings) -> AttackPlanner:
    server = Server(reply) if reply is not None else None
    return AttackPlanner(
        OllamaSettings(**settings),
        usage_log=tmp_path / "llm-usage" / "red.jsonl",
        transport=httpx.MockTransport(server) if server else None,
    )


def read_log(tmp_path) -> list[dict]:
    path = tmp_path / "llm-usage" / "red.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---- deterministic order (the always-available fallback) ----------------------------------


def test_deterministic_order_is_cvss_then_family_then_id() -> None:
    items = _flatten(sample_plan())
    ordered = [it.id for it in _deterministic_order(items)]
    assert ordered == ["web_session-1", "business_logic-0", "web_session-0"]  # 8.5, 6.5, 6.1


def test_describe_falls_back_to_the_vulnerability_name_and_type() -> None:
    named = SimpleNamespace(vulnerability=SimpleNamespace(cvss_score=5.0, name="some.vuln"))
    assert _describe(named) == ("some.vuln", 5.0)  # no technique attr -> the vuln name
    bare = SimpleNamespace()  # neither technique nor vulnerability
    assert _describe(bare) == ("SimpleNamespace", 0.0)


def test_disabled_planner_uses_the_deterministic_order_without_calling_out(tmp_path) -> None:
    result = planner(tmp_path, enabled=False).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "disabled"
    assert [it.id for it in result.items] == ["web_session-1", "business_logic-0", "web_session-0"]
    assert read_log(tmp_path)[0]["outcome"] == "disabled"


def test_an_empty_plan_is_handled(tmp_path) -> None:
    result = planner(tmp_path, reply=ollama_reply([])).order(HypothesisPlan())
    assert result.items == () and result.outcome == "empty" and result.source == "fallback"
    assert len(read_log(tmp_path)) == 1


# ---- the LLM is consulted and strictly validated ------------------------------------------


def test_a_valid_permutation_from_the_model_is_applied(tmp_path) -> None:
    order = ["web_session-0", "business_logic-0", "web_session-1"]
    result = planner(tmp_path, reply=ollama_reply(order)).order(sample_plan())
    assert result.source == "llm" and result.outcome == "ok"
    assert [it.id for it in result.items] == order
    assert result.rationale == "most impactful first"
    assert read_log(tmp_path)[0]["source"] == "llm"


def test_the_prompt_carries_no_target_only_opaque_ids(tmp_path) -> None:
    server = Server(ollama_reply(["web_session-1", "business_logic-0", "web_session-0"]))
    p = AttackPlanner(
        OllamaSettings(), usage_log=tmp_path / "x.jsonl", transport=httpx.MockTransport(server)
    )
    p.order(sample_plan())
    prompt = json.loads(server.requests[0].content)["prompt"]
    assert "web_session-0" in prompt and "ssrf.oob" in prompt
    assert "juice-shop" not in prompt and "http://" not in prompt and "password" not in prompt


@pytest.mark.parametrize(
    "order",
    [
        ["web_session-1", "business_logic-0"],  # dropped an item
        ["web_session-1", "business_logic-0", "web_session-0", "invented-9"],  # invented one
        ["web_session-1", "web_session-1", "business_logic-0"],  # duplicate / not a permutation
    ],
)
def test_a_non_permutation_is_rejected_and_falls_back(tmp_path, order) -> None:
    result = planner(tmp_path, reply=ollama_reply(order)).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "not_permutation"
    assert [it.id for it in result.items] == ["web_session-1", "business_logic-0", "web_session-0"]


def test_a_non_json_reply_falls_back(tmp_path) -> None:
    reply = httpx.Response(200, json={"response": "I think you should try the SSRF first!"})
    result = planner(tmp_path, reply=reply).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "invalid_json"


def test_a_json_reply_without_an_order_array_falls_back(tmp_path) -> None:
    reply = httpx.Response(200, json={"response": json.dumps({"rationale": "no order key"})})
    result = planner(tmp_path, reply=reply).order(sample_plan())
    assert result.outcome == "invalid_json" and result.source == "fallback"


# ---- the live call can fail; planning must not -------------------------------------------


def test_a_timeout_falls_back(tmp_path) -> None:
    result = planner(tmp_path, reply=httpx.ReadTimeout("slow")).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "timeout"


def test_an_unreachable_server_falls_back(tmp_path) -> None:
    result = planner(tmp_path, reply=httpx.ConnectError("refused")).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "unreachable"


def test_a_5xx_from_ollama_falls_back(tmp_path) -> None:
    result = planner(tmp_path, reply=httpx.Response(503)).order(sample_plan())
    assert result.source == "fallback" and result.outcome == "unreachable"  # HTTPStatusError


# ---- usage log ----------------------------------------------------------------------------


def test_one_usage_line_per_call_with_no_sensitive_fields(tmp_path) -> None:
    p = planner(
        tmp_path, reply=ollama_reply(["web_session-1", "business_logic-0", "web_session-0"])
    )
    p.order(sample_plan())
    p.order(sample_plan())
    lines = read_log(tmp_path)
    assert len(lines) == 2
    for line in lines:
        assert line["model"] == DEFAULT_MODEL and line["service"] == "red"
        assert line["n_items"] == 3 and line["outcome"] == "ok"
        assert set(line) == {
            "ts",
            "service",
            "component",
            "model",
            "call_id",
            "latency_ms",
            "n_items",
            "source",
            "outcome",
        }
    assert lines[0]["call_id"] != lines[1]["call_id"]


def test_the_plan_result_exposes_the_original_hypotheses(tmp_path) -> None:
    plan = sample_plan()
    result = planner(tmp_path, enabled=False).order(plan)
    originals = (*plan.business_logic, *plan.web_session)
    assert len(result.hypotheses) == 3
    assert all(h in originals for h in result.hypotheses)


def test_a_log_write_failure_does_not_break_planning(tmp_path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")  # the usage log's parent cannot be created under it
    p = AttackPlanner(OllamaSettings(enabled=False), usage_log=blocker / "red.jsonl")
    result = p.order(sample_plan())  # must not raise
    assert result.source == "fallback" and len(result.items) == 3
