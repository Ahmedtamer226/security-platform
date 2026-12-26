"""M09-02: drafted rationales are grounded in both clauses, stored nowhere."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from app.modules.regulatory_rag.backends import BackendUnavailable
from tests.conftest import ADMIN_PASSWORD

SOURCE = "Notify the supervisory authority within 72 hours of becoming aware of a breach."
TARGET = "Report incidents within defined times to the designated authority."


class _Model:
    name = "stub-model"

    def __init__(self, answer):
        self.answer = answer

    def generate_json(self, system, user, schema, task):
        assert SOURCE in user and TARGET in user and task == "mapping_rationale"
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _setup(client):
    token = client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
    ).json()["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    ids = []
    for framework, clause, text in (("GDPR", "Art. 33", SOURCE), ("NIST-800-53", "IR-6", TARGET)):
        reply = client.post(
            "/api/v1/compliance/requirements",
            json={
                "framework_id": framework,
                "clause_id": clause,
                "title": clause,
                "text": text,
                "source_note": "synthetic test text",
            },
        )
        assert reply.status_code == 201, reply.text
        ids.append(reply.json()["requirement_id"])
    return {"source_requirement_id": ids[0], "target_requirement_id": ids[1]}


GOOD = {
    "related": True,
    "rationale": "Both require timely reporting to an authority; only the first fixes 72 hours.",
    "source_quote": "within 72 hours of becoming aware",
    "target_quote": "Report incidents within defined times",
}


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (GOOD, "drafted"),
        ({**GOOD, "source_quote": "within 24 hours of the breach"}, "discarded"),
        ({**GOOD, "related": False}, "unrelated"),
    ],
)
def test_draft_needs_real_quotes(app_client, answer, status) -> None:
    body = _setup(app_client)
    app_client.app.state.rag.llm = _Model(answer)
    reply = app_client.post("/api/v1/compliance/mappings/draft-rationale", json=body)
    assert reply.status_code == 200, reply.text
    draft = reply.json()
    assert draft["status"] == status
    assert (draft["rationale"] is not None) == (status == "drafted")
    assert len(draft["evidence"]) == (2 if status == "drafted" else 0)
    assert app_client.get("/api/v1/compliance/mappings").json() == []  # nothing stored


def test_no_model_means_no_draft(app_client) -> None:
    body = _setup(app_client)
    app_client.app.state.rag.llm = _Model(BackendUnavailable("down"))
    reply = app_client.post("/api/v1/compliance/mappings/draft-rationale", json=body)
    assert reply.status_code == 503, reply.text
