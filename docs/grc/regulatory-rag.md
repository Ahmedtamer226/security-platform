# GRC Regulatory Knowledge Base (Phase 3, SRS M08)

## What it does
1. **Upload**: an administrator uploads an *authorized* PDF copy of a regulation and records where it came from (`source_note`). GRC ships **no regulation text**. All seven required frameworks start as `unavailable` until a copy is indexed.
2. **Validate** (`pdf_security.py`): checks the `%PDF` header and size (max 25 MB) and rejects active content (JavaScript, OpenAction/AA, Launch, embedded files, XFA, also hex-escaped names such as `/J#61vaScript`). It also refuses encryption, unparseable files, and files with 0 or more than 1500 pages. Files are stored under a random name; the original name is metadata only. Duplicates (same SHA-256 and framework) return 409.
3. **Index** (background task, `extraction.py`): pypdf text with real page numbers → clause segments (style per framework: ISO `A.5.15`, PCI `8.3.1`, `Article 3`, NIST `AC-2(1)`, SP 800-30 sections) → chunks of up to 1200 characters with a 150-character overlap → embeddings → vector store. Each chunk keeps its framework, clause id, article number and page range. A chunk containing instruction-like text gets `injection_flag`.
4. **Ask** (`POST /api/v1/regulations/ask`): role-filtered retrieval (top-k 6, minimum cosine 0.30), then the local LLM, then citation checks.

## Who sees what
| Access level | red_operator | soc_analyst | ciso | admin |
|---|---|---|---|---|
| public | ✓ | ✓ | ✓ | ✓ |
| internal | ✓ | ✓ | ✓ | ✓ |
| restricted | – | – | ✓ | ✓ |

The filter is applied **inside** the vector search (Chroma `where document_id $in [...]`) and checked a second time on every hit. A restricted document returns 404 to anyone not allowed, so its existence is not revealed. Service tokens have no chatbot access.

## Answer statuses
| status | meaning | AI text shown? |
|---|---|---|
| `answered` | model answer citing ≥1 supplied source | yes, labelled `ai_generated: true` |
| `insufficient_evidence` | model said the sources don't answer it | yes, labelled |
| `unsupported_answer_discarded` | model cited nothing valid → answer thrown away | no |
| `llm_unavailable` | Ollama down/disabled → retrieved clauses only | no |
| `no_evidence` | nothing above the similarity threshold → refuses | no |
| `no_documents` | nothing indexed that this user may see | no |
| `retrieval_unavailable` | embedding/vector service down | no |

The response keeps `explanation` (AI, labelled) separate from `regulatory_text` (the original extracted text with clause, page and a `#page=N` link to the PDF). The answer never mixes the two.

## Prompt-injection defences
- Retrieved text is untrusted data. Lines that look like instructions to an AI (ignore/disregard instructions, "you are now", fake `<system>` tags, "approve this risk", reveal secrets…) are replaced before they reach the model, and the user gets a warning.
- Sources are wrapped in `<source id="S1">` blocks; the system prompt says to treat them as data only.
- The output is forced to a JSON schema (Ollama `format`). Citations that don't match a supplied source are dropped. With no valid citation the answer is discarded.
- The LLM has **no tools**: it cannot change records, approve, contain or read secrets. Temperature 0, seed 42.
- The audit log stores a 16-character hash of the question, never the question itself (it may contain personal data).

## Policy hierarchy (`/api/v1/policies`)
`generate` retrieves supporting clauses. If there are none it returns **422**: no draft without evidence. It then creates a linked POLICY → STANDARD → SOP set:
- origin `ai_draft` when the model returns a cited draft;
- origin `template` (headings plus the references, for a human to write) when the model is unavailable or cites nothing.

Life cycle: `draft → submit → in_review → CISO decision → approved | rejected`.
- Every edit creates a new version; history is never overwritten.
- Editing an approved document sends it back to `draft`.
- Only a **human with `approvals:decide`** (the CISO) may decide, and never on a version they authored (separation of duties). Admin and service tokens cannot approve.

## AI governance registry (`/api/v1/ai-models`)
Four models are seeded from `shared/fixtures/grc/ai_models.json` (Red planner, Blue anomaly detector, Blue triage assistant, GRC assistant), all `pending_review`.
- The admin registers and edits models; the CISO approves, rejects or retires them.
- Any edit to an approved model sends it back to `pending_review`.
- `applicable_requirements` is filled in by the reviewer from indexed clauses. GRC does not invent ISO 42001 or PDPL clause numbers.

## Backends
| setting | production (Docker) | tests / no Ollama |
|---|---|---|
| `GRC_EMBEDDER` | `ollama` (`nomic-embed-text:v1.5`) | `hashing` (keyword feature hashing, *not semantic*) |
| `GRC_VECTOR_STORE` | `chroma` (persistent, telemetry off) | `memory` |
| `GRC_LLM_BACKEND` | `ollama` (`qwen2.5:3b-instruct-q4_K_M`) | `disabled` (retrieval + templates) |

Every answer reports which embedder and store were used, so hashing results are never mistaken for semantic search. Only the local Ollama container is ever called.

## Getting the documents (your task)
Download each framework from its official publisher (the catalog's `obtain_from` field), using a copy you are licensed to use (ISO and PCI copies via the university or the standard bodies; GDPR, NIST and the Egyptian PDPL are public). Upload it with the correct `framework_id` and an honest `source_note`.
