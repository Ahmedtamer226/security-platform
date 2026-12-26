"""M08-02: any uploaded text becomes structured, cited obligations."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from app.modules.regulatory_rag import extraction, obligations
from tests.conftest import ADMIN_PASSWORD
from tests.pdfs import text_pdf


def test_extracts_type_actor_and_duty() -> None:
    found = obligations.extract(
        "1. The controller shall notify the authority within 72 hours. "
        "Processors must not transfer data abroad without authorisation. "
        "It should keep a written record of each breach. The weather is mild."
    )
    assert [(o["type"], o["actor"]) for o in found] == [
        ("obligation", "The controller"),
        ("prohibition", "Processors"),
        ("recommendation", None),
    ]
    assert found[0]["duty"].startswith("notify the authority")


def test_overlapping_chunks_rebuild_the_clause_and_contents_lines_are_skipped() -> None:
    whole = "".join(f"Sentence number {i} of a long clause. " for i in range(200))
    segment = extraction.Segment("5.1", None, 1, 2, whole)
    chunks = extraction.chunk_segments([segment])
    assert len(chunks) > 2
    assert obligations.join_chunks([c.text for c in chunks]).split() == whole.split()
    page = extraction.PageText(1, "Article (3) ........ 7\nArticle (3)\nThe controller shall act.")
    clause = [s for s in extraction.segment_clauses([page], "article") if s.clause_id]
    assert len(clause) == 1 and "shall act" in clause[0].text


def test_uploaded_pdf_is_immediately_listed_as_obligations(app_client) -> None:
    token = app_client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
    ).json()["access_token"]
    app_client.headers["Authorization"] = f"Bearer {token}"
    pdf = text_pdf([["Article (1)", "The operator shall report every incident within one day."]])
    reply = app_client.post(
        "/api/v1/regulations/documents",
        files={"file": ("unseen.pdf", pdf, "application/pdf")},
        data={
            "framework_id": "OTHER",
            "title": "Unseen regulation",
            "source_note": "synthetic test document",
            "access_level": "internal",
        },
    )
    assert reply.status_code in (201, 202), reply.text
    document_id = reply.json()["document_id"]
    body = app_client.get(f"/api/v1/regulations/documents/{document_id}/obligations").json()
    (item,) = body["obligations"]
    assert item["actor"] == "The operator" and item["page_start"] == 1
    assert item["clause_id"].startswith(("Article", "page"))


def test_ai_registry_tracks_limits_minimisation_and_privacy(app_client) -> None:
    """M08-04: every seeded model states them, and none claims compliance unreviewed."""
    token = app_client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
    ).json()["access_token"]
    body = app_client.get("/api/v1/ai-models", headers={"Authorization": f"Bearer {token}"}).json()
    models = body["items"] if isinstance(body, dict) else body
    assert models
    for m in models:
        assert m["autonomy_privilege_limits"] and m["data_minimisation"]
        assert {p["status"] for p in m["privacy_compliance"]} == {"not_assessed"}
