# Phase 3 report: Regulatory RAG, policy hierarchy, AI governance

## Delivered
- Regulatory knowledge base: secure PDF upload, background indexing, clause-aware chunking, role-filtered retrieval, cited chatbot with prompt-injection guard and deterministic fallbacks.
- Policy → Standard → SOP generator with version history and CISO-only, separation-of-duties approval.
- AI model governance registry with seeded Red/Blue/GRC models.
- Alembic migration `0002_phase3`.
- Settings `GRC_EMBEDDER`, `GRC_VECTOR_STORE`, `GRC_LLM_BACKEND`, `GRC_UPLOADS_DIR`, `GRC_CHROMA_DIR`.
- New dependencies `pypdf`, `chromadb`, `python-multipart`, and `reportlab` (dev only).

## Endpoints
`GET /api/v1/regulations/frameworks` · `POST|GET /api/v1/regulations/documents` · `GET|DELETE /api/v1/regulations/documents/{id}` · `GET …/{id}/file` · `POST …/{id}/reindex` · `GET /api/v1/regulations/chunks/{id}` · `POST /api/v1/regulations/ask` · `POST /api/v1/policies/generate` · `GET /api/v1/policies[/{id}]` · `PUT /api/v1/policies/{id}` · `POST /api/v1/policies/{id}/submit|decision` · `GET|POST /api/v1/ai-models` · `GET|PATCH /api/v1/ai-models/{id}` · `POST /api/v1/ai-models/{id}/review`

## Test status
Run on the user's machine (Windows, Python 3.12.6, 2026-12-24), from `grc/`:
`pytest --basetemp=D:\secplat\.pytest-tmp --cov=app`

| result | value |
|---|---|
| tests | **137 passed**, 0 failed, 0 skipped (39 s) |
| total coverage | **91%** |
| `regulatory_rag/extraction.py`, `guard.py` | 100% |
| `regulatory_rag/service.py` | 89% |
| `policy/service.py` | 90% |
| `ai_governance/service.py` | 91% |
| `regulatory_rag/backends.py` | 60% (Ollama/Chroma paths need Docker) |

Phase 1 and 2 tests still pass, with no regressions. Migration `0002_phase3` is checked against the ORM models by `test_migrations.py`.

The pure tests found and fixed two real defects:
- NIST enhancements (`AC-2(1)`) were cut to `AC-2`, because `\b` cannot match after `)`.
- Article clauses were stored as a bare `3`; they are now normalised to `Article 3`.

## Not done / limits (honest)
- Real Ollama/Chroma path not yet exercised: needs Docker with the models pulled. Tests use the offline doubles.
- No regulation PDFs are indexed. All seven frameworks show `unavailable` until authorized copies are uploaded.
- Scanned PDFs (no text layer) fail indexing with a clear message; OCR is out of scope.
- The injection filter is pattern-based, so it is a defence layer, not a guarantee. The real protections are that the model has no tools or authority, and that citations are validated.
- The hashing embedder matches keywords only; similarity thresholds must be re-tuned once the real embedder runs.
- Restricted-document visibility per role is our design choice; confirm it with the team.
