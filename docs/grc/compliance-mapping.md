# Compliance mapping, gap analysis and traceability (Phase 4, SRS M09)

## Requirements
A requirement is one clause or control that the organisation must meet. Its text comes from one of two places:
- **an indexed regulatory chunk** (`POST /compliance/requirements` with `chunk_id`, or `POST /compliance/requirements/import` for every numbered clause of a document). This keeps the page and document reference.
- **an administrator** who types the text from an authorized copy and records where it came from (`source_note`).

GRC never writes clause text itself.

## Mappings (`/compliance/mappings`)
| classification | meaning | target clause | evidence needed |
|---|---|---|---|
| equivalent | same outcome; meeting one meets the other | required | ≥1 item |
| overlapping | shared core, each asks for something extra | required | ≥1 item |
| partial | one covers only part of the other | required | ≥1 item |
| framework_specific | no counterpart in the target framework | must be empty | rationale only |

Every mapping stores both clause texts (a snapshot of what was compared), a legal/technical rationale of at least 40 characters, the supporting evidence, an optional similarity score with its method, and the reviewer, review status and time.

**Similarity is never a classification.** `GET /compliance/requirements/{id}/candidates` ranks target clauses by embedding similarity and labels them "candidates only". A person chooses the classification and writes the rationale, and a **different** person with `compliance:review` (CISO or admin) approves it. Self-review returns 409. Editing an approved mapping sends it back to `proposed`.

## Implementation status and evidence
`PUT /compliance/requirements/{id}/status`:
- **implemented** needs at least one *supporting* evidence item: an **approved** policy, an incident whose containment was **executed**, or a described document. It is refused while an evidence-linked Red finding is still open. A finding counts as fixed once Blue reports a PoC retest with `patched` and `control_check: passed`.
- **partial** needs evidence plus a note on what is missing.
- **missing** needs a note.
- **not applicable** needs a justification.
- A risk link is context only. It never proves a control works.

A requirement is never marked compliant automatically. An approved *equivalent* mapping to an implemented requirement appears only as a `reuse_hint` in the gap analysis.

## Gap analysis (`GET /compliance/gap-analysis`)
For each framework the report gives: total, applicable, implemented, partially implemented, missing, awaiting review (`not_assessed`), not applicable, and
`coverage = (implemented + 0.5 × partial) / applicable` (with `strict_coverage = implemented / applicable` beside it).
Counting partial as half is our choice; we say so in the report.

## Traceability graph (`GET /compliance/traceability`)
`clause --defines--> control --implemented_by/addressed_by--> policy`, `control --contradicted_by--> Red finding --raised--> risk`, `control --evidenced_by--> Blue incident --lowered--> risk`, `control --maps_to--> control`.
- Each node carries its source, status, evidence, relationships and associated risks.
- `GET /compliance/traceability/nodes/{id}` returns one node; the frontend (Phase 7) makes the graph interactive.
- `addressed_by` comes automatically from policy versions that cite the clause's chunk.
- Clauses from restricted documents are hidden from roles that cannot see them.
