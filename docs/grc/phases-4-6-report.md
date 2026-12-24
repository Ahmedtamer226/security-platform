# Phases 4-6 report: compliance mapping, risk treatment, business continuity

## Delivered
| Phase | Modules | Endpoints |
|---|---|---|
| 4 – M09 | requirements catalog (from indexed chunks or authorized text), 4-class mappings with rationale, evidence and second-person review, similarity candidates, evidence-based status, gap analysis, traceability graph | `/api/v1/compliance/*` |
| 5 – M11 | treatment plans (4 strategies), PuLP optimizer with mandatory/dependency/floor constraints and explanations, shared CISO approval workflow (step-up password, snapshot check, HMAC-signed decision, append-only history) | `/api/v1/treatments*`, `/api/v1/approvals*` |
| 6 – M12 | BIA (invariant in code and DB), versioning and CISO approval, DR site recommendation, SLA scanner, CSIRT roster/assignments/escalation, GDPR/PDPL breach clock, AAR generated at exercise end with CISO sign-off and PDF | `/api/v1/bia*`, `/api/v1/bcm/sla*`, `/api/v1/csirt/*`, `/api/v1/breach*`, `/api/v1/aar*` |

Supporting changes:
- Migration `0003_phases_4_6`: 13 tables.
- 17 new permissions.
- Fixtures: `csirt.json` and `sla_targets.json`.
- Runtime dependencies: `pulp`, `reportlab`.
- Setting: `GRC_APPROVAL_SIGNING_KEY`.

## Test status
Run on the user's machine (Windows, Python 3.12.6, PuLP 3.3.2, 2026-12-24), from `grc/`:

| result | value |
|---|---|
| final run | **217 passed**, 0 failed (73 s) |
| first run | 216 passed, 1 failed |
| failure | `test_bia_versioning_and_ciso_approval`: the test sent a 1-character `change_note` (minimum is 3), so it got 422 from input validation instead of the 409 "pending approval" lock it meant to check. The test was fixed; the application was correct. |
| total coverage | **90%** |
| new modules | `aar.py` 100%, `breach_rules.py` 100%, `bia_rules.py` 97%, `sla_scan.py` 97%, `approvals/service.py` 94%, `optimizer.py` 92% |
| PuLP vs exhaustive | identical optimum on all test cases |

PuLP 3.3 prints deprecation warnings for `LpVariable(...)` and `PULP_CBC_CMD`; both still work, and `pulp<4` is pinned.

## Master-prompt tests covered
- **Compliance:** equivalent, overlapping, partial and framework-specific mappings; missing evidence; gap calculation; traceability relationships.
- **CISO:** non-CISO cannot approve; a pending request stays pending; a valid approval records rationale and approver; rejected requests keep their history; decisions are audit-logged.
- **BIA:** RTO + WRT ≤ MTD valid, > MTD rejected, RPO tested independently.

## Design decisions to confirm with the team
- Coverage counts *partial* as half.
- DR site capability ranges are planning assumptions.
- SLA targets per tier (`sla_targets.json`) are lab defaults.
- AAR MTTR is measured from detection (same open question as Phase 1).
- The CISO must re-enter their password to decide.
- The PDPL notification deadline is not built in; it must be configured from the indexed law.

## Limits (honest)
- The API tests and the PuLP path have not run yet; they run on the user's machine.
- The SLA scan is keyword-based: it can miss unusual wording and is a review aid, not legal analysis.
- Recommendations in the AAR are rule-based; no LLM narrative yet.
- The traceability graph is built per request (fine at lab scale); the interactive view is Phase 7 frontend work.
