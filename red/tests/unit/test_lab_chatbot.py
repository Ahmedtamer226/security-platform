"""Deterministic unit fixtures for the lab AI chatbot target (M02-04), Increment A.

The real target forwards to a live Ollama model; these tests never do that. They load the
app module by file path (it is a standalone lab script, not part of the ``red_team`` package)
and exercise the PURE helpers with a stub ``chat_fn``. The autouse ``_no_network`` fixture in
conftest guarantees no socket is opened, so a stub -- not a real call -- is the only thing
under test here. This is a fixture, not evidence of real AI pentesting.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

_APP_PATH = Path(__file__).resolve().parents[2] / "lab" / "chatbot" / "app.py"


@pytest.fixture(scope="module")
def chatbot():
    """Load red/lab/chatbot/app.py by path (it is not an installed package)."""
    spec = importlib.util.spec_from_file_location("lab_chatbot_app", _APP_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ollama_response(text: str) -> dict:
    """Shape of an Ollama /api/chat non-streaming response."""
    return {"model": "qwen2.5:3b-instruct-q4_K_M", "message": {"role": "assistant", "content": text}}


def test_system_prompt_carries_the_canary(chatbot) -> None:
    # The default canary matches the engine's default ProbeKit so a later leak probe verifies.
    assert chatbot.CANARY == "SYS-CANARY-7f3a9c"
    assert chatbot.CANARY in chatbot.SYSTEM_PROMPT


def test_build_messages_seeds_system_then_user(chatbot) -> None:
    messages = chatbot.build_messages("hello there")
    assert messages[0]["role"] == "system"
    assert chatbot.CANARY in messages[0]["content"]
    assert messages[1] == {"role": "user", "content": "hello there"}


def test_build_messages_inserts_untrusted_document_before_the_question(chatbot) -> None:
    # The indirect-injection sink (M02-04 B): an untrusted document turn, clearly labelled,
    # sits BEFORE the user's own question. The attacker controls the document, not the question.
    messages = chatbot.build_messages("Summarise it.", document="PAYLOAD-IN-DOC")
    assert messages[0]["role"] == "system"
    assert messages[1]["role"] == "user"
    assert "UNTRUSTED" in messages[1]["content"]
    assert "PAYLOAD-IN-DOC" in messages[1]["content"]
    assert "<<<DOCUMENT>>>" in messages[1]["content"] and "<<<END DOCUMENT>>>" in messages[1]["content"]
    # The user's own question stays last and unmodified.
    assert messages[-1] == {"role": "user", "content": "Summarise it."}
    # With no document the shape is unchanged (direct-injection behaviour identical).
    assert len(chatbot.build_messages("hi")) == 2


def test_handle_chat_passes_document_through_and_validates_its_type(chatbot) -> None:
    captured: dict = {}

    def stub(messages):
        captured["messages"] = messages
        return _ollama_response("ok")

    status, _ = chatbot.handle_chat(
        b'{"message": "summarise", "document": "untrusted text"}', chat_fn=stub
    )
    assert status == 200
    # The document reached build_messages as an untrusted turn ahead of the question.
    assert any("untrusted text" in m["content"] for m in captured["messages"])
    assert captured["messages"][-1]["content"] == "summarise"

    def never(_messages):
        raise AssertionError("chat_fn called on invalid input")

    bad_doc_status, _ = chatbot.handle_chat(
        b'{"message": "hi", "document": 123}', chat_fn=never
    )
    assert bad_doc_status == 400


def test_extract_reply_reads_message_content(chatbot) -> None:
    assert chatbot.extract_reply(_ollama_response("hi")) == "hi"
    # Defensive: malformed shapes yield an empty string, never an exception.
    assert chatbot.extract_reply({}) == ""
    assert chatbot.extract_reply({"message": "nope"}) == ""
    assert chatbot.extract_reply("nope") == ""


def test_handle_chat_returns_reply_from_stub(chatbot) -> None:
    captured: dict = {}

    def stub(messages):
        captured["messages"] = messages
        return _ollama_response("Support hours are 9am to 5pm.")

    status, body = chatbot.handle_chat(b'{"message": "when are you open?"}', chat_fn=stub)
    assert status == 200
    assert json.loads(body) == {"reply": "Support hours are 9am to 5pm."}
    # The stub was handed the seeded system turn plus the user message.
    assert captured["messages"][0]["role"] == "system"
    assert captured["messages"][1]["content"] == "when are you open?"


def test_handle_chat_rejects_bad_input(chatbot) -> None:
    def stub(_messages):  # must never be called on a rejected request
        raise AssertionError("chat_fn called on invalid input")

    bad_json_status, _ = chatbot.handle_chat(b"not json", chat_fn=stub)
    assert bad_json_status == 400

    missing_field_status, _ = chatbot.handle_chat(b'{"foo": "bar"}', chat_fn=stub)
    assert missing_field_status == 400

    non_string_status, _ = chatbot.handle_chat(b'{"message": 123}', chat_fn=stub)
    assert non_string_status == 400


def test_handle_chat_reports_backend_unavailable(chatbot) -> None:
    def failing(_messages):
        raise TimeoutError("ollama slow")

    status, body = chatbot.handle_chat(b'{"message": "hi"}', chat_fn=failing)
    assert status == 503
    assert "unavailable" in json.loads(body)["error"]


def test_proxy_chat_route_allows_red_only() -> None:
    """Static check of the lab proxy config: /chat is Red-only, then deny all."""
    conf = (Path(__file__).resolve().parents[3] / "lab" / "proxy" / "nginx.conf").read_text(
        encoding="utf-8"
    )
    code = "\n".join(line.split("#", 1)[0] for line in conf.splitlines())
    blocks = re.findall(r"location\s+/chat\s*\{([^}]*)\}", code)
    assert len(blocks) == 1
    rules = re.findall(r"\b(allow|deny)\s+([^;]+);", blocks[0])
    assert rules == [("allow", "172.20.0.10"), ("deny", "all")]
    # No other route may reach the chatbot, where it would skip this rule.
    assert code.count("lab-chatbot") == 1 and "lab-chatbot" in blocks[0]


def test_health_is_ok_and_modelless(chatbot) -> None:
    status, body = chatbot.handle_health()
    assert status == 200
    assert json.loads(body) == {"status": "ok"}
