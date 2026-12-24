# GRC Phase 2 report: Risk engine

## Delivered

- **Pluggable methodologies** (`app/modules/risk_engine/methodologies.py`): one interface,
  three implementations: ISO/IEC 27005-inspired (default, identical to Phase 1), NIST
  SP 800-30-inspired and OCTAVE Allegro-inspired. Each returns likelihood, impact, score,
  rating and a step-by-step explanation. Selected with `GRC_RISK_METHODOLOGY` (validated
  at startup) and stored on every risk.
- **Live risk uses the active methodology**: findings create risks with it, and
  containments re-rate residual risk with the risk's own methodology.
- **SPOF modeling** (`spof.py`): transitive dependents and articulation points (Tarjan)
  from the asset dependency graph. It feeds impact in the NIST and OCTAVE models.
- **STRIDE view** per asset and category.
- **Executive dashboard endpoint**: totals (assets, tier 1, open/critical findings, risks
  by rating), inherent and residual distributions, risk by department / asset /
  framework, STRIDE counts, the exposure trend, and the latest findings, incidents and
  containments.
- **Register edits**: owner, existing controls, open/closed with a mandatory closure
  reason. CISO and admin only (`risks:write`), audited, and they never change scores.

## New endpoints

| Method | Path | Who |
|---|---|---|
| GET | `/api/v1/risk-methodologies` | risks:read |
| GET | `/api/v1/risks/{risk_id}/compare` | risks:read |
| PATCH | `/api/v1/risks/{risk_id}` | risks:write (CISO, admin) |
| GET | `/api/v1/dashboard/risk` | risks:read |
| GET | `/api/v1/risk-analysis/stride` | risks:read |
| GET | `/api/v1/risk-analysis/spof` | risks:read |

No database migration was needed: Phase 1 already stored `methodology`, `stride`,
`risk_owner`, `existing_controls` and the risk history.

## Tests

Run on Hamo's machine on 24 Dec 2026 (Windows, Python 3.12.6):
`pytest --basetemp=D:\secplat\.pytest-tmp --cov=app` → **93 passed, 0 failed, coverage 93%**.

| Suite | Tests | Result |
|---|---|---|
| Methodologies + SPOF (pure logic) | 12 | passed |
| API: methodologies, compare, configured methodology, dashboard before/after containment, STRIDE, SPOF, register edits and permissions | 8 | passed |
| All Phase 1 suites (incl. closed loop and migration check) | 73 | passed |

## To confirm

1. **NIST risk table**: check the 5×5 table against the authorized SP 800-30 Rev.1 copy once
   it is indexed in M08 (Phase 3). The code says so next to the table.
2. **OCTAVE impact-area ranking** (reputation > financial > productivity > fines >
   safety) is our choice for this lab; OCTAVE Allegro expects the organization to rank
   its own areas. Easy to change in `OCTAVE_AREA_WEIGHTS`.
3. **Which methodology to demo** with the CISO view. The default stays ISO so that the
   Phase 1 numbers (16 → 4) are unchanged.

## Next: Phase 3 (regulatory RAG)

PDF upload and validation, page/clause extraction, ChromaDB + Ollama embeddings, cited
chatbot answers, policy hierarchy generator, AI governance registry.
