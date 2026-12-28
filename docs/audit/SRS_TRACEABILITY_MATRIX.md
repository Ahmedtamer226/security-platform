# SRS Traceability Matrix

**SRS source of truth:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (v2.0).
**Commit:** `main` @ `64586ad`.

**Status legend**
- **PASS** — implemented *and* backed by live evidence or an executed test in this audit.
- **PARTIAL** — implemented, but integration/behaviour only partly evidenced.
- **CODE‑ONLY / NOT VERIFIED** — implementation present in source, but **not executed or exercised** during this audit (no live call, no test run here).
- **FAIL** — required behaviour missing or broken.

> Evidence discipline (per audit rules): a passing unit test does **not** by itself prove an end‑to‑end requirement, and a defined endpoint does **not** prove integration. "PASS" below is reserved for requirements with live request/response evidence (see INTEGRATION_TEST_REPORT.md) or a directly relevant executed test.

---

## M01 — Shared Context, Identity & Cross‑Course API Gateway
| ID | Requirement | Subsystem | Implementation | Evidence | Status |
|---|---|---|---|---|---|
| M01‑01 | Synthetic asset & identity registry | GRC | `shared/fixtures/grc/assets.json` (13 assets, tiers 1–4), `grc/.../asset_registry` | API‑01 returns assets live | **PASS** |
| M01‑02 | API‑01 `GET /api/v1/assets/profile` | GRC | `grc/app/api/assets.py:24` (`summary="API-01…"`) | `GET → 200` with `criticality_tier, mtd_minutes, rpo_minutes, applicable_standards` | **PASS** |
| M01‑03 | API‑02 X‑Exercise‑Run‑ID / X‑Attack‑Stage tagging | Red/Blue | `red/.../scope/correlation.py`; Blue correlation | Code present; **not traced on the wire** | **CODE‑ONLY** |
| M01‑04 | API‑03 `POST /api/v1/findings` (JSON+SARIF, reject unverified) | GRC | `grc/app/api/findings.py`, `gateway/validation.py` | `POST → 201`; unverified → `422 "verified must be true"` | **PASS** |
| M01‑05 | API‑04 `POST /api/v1/incidents` | GRC | `grc/app/api/incidents.py` | `POST → 201 accepted` | **PASS** |
| M01‑06 | Role‑based workspaces | Frontend/GRC | `frontend/src/workspaces/{red,blue,grc,admin}` + GRC RBAC | Code present; frontend tests pass; not oral‑verified | **PARTIAL** |

## M02 — Reconnaissance & Multi‑Domain Offensive Engine (Red)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M02‑01 | GRC‑driven target prioritization | `recon/targets.py`, consumes API‑01 | Red tests pass | **PARTIAL** (not live‑ranked this pass) |
| M02‑02 | Web & session exploitation (XSS/SQLi/SSRF/…) | `orchestrator/web_session.py` | Red tests pass; **SQLi step executed live** in the chain | **PASS** |
| M02‑03 | Business logic / access control | `orchestrator/business_logic.py` | Red tests pass; **BAC step executed live** in the chain | **PASS** |
| M02‑04 | LLM & ML endpoint red teaming | `orchestrator/llm.py` | Red tests pass; **not run vs a live LLM endpoint** | **CODE‑ONLY** |
| M02‑05 | Mobile backend & API traffic analyzer | `orchestrator/api_mobile.py`, `recon/openapi.py` | Red tests pass | **PARTIAL** |

## M03 — Stateful Attack‑Chain Orchestration (Red)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M03‑01 | Persistent session & memory | `orchestrator/memory.py` | Red tests pass | **PARTIAL** (unit‑level) |
| M03‑02 | Reflection & parser context inspector | `orchestrator/context_inspector.py` | Red tests pass | **PARTIAL** |
| M03‑03 | **Multi‑step attack chain (mandatory)** | `orchestrator/chain_planner.py` | **Live chain SQLi→BAC verified & delivered to GRC** (RED_LIVE report) | **PASS (capability)** / **PARTIAL (not wired into campaign path)** |
| M03‑04 | Loop prevention & rate governor | `orchestrator/governor.py` | Red tests pass | **PARTIAL** |

## M04 — Verification, Sandboxing & SARIF (Red)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M04‑01 | Hard‑coded target allowlist | `scope/guard.py`, `transport.py`, `pinned_backend.py` | Live chain ran through `PortRestrictedGuard`; Red tests pass | **PASS** |
| M04‑02 | Headless browser & OOB verifier | `verification/browser_probe.py`, `oob_probe.py`, `timing_probe.py` | Live replay verified the chain; Red tests pass | **PASS** |
| M04‑03 | Anti‑hallucination gate (0% unverified) | `verification/promotion.py`, `replay.py` | Stored finding `verified: true`; GRC `422` on unverified | **PASS** |
| M04‑04 | Chained JSON & SARIF 2.1.0 exporter | `reporting/`, `red/lab/evidence/chain_finding.sarif` | SARIF produced + accepted by GRC | **PASS** |

## M05 — Telemetry Ingestion & Normalization (Blue)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M05‑01 | Multi‑vendor perimeter collector | `collectors/fortigate.py`, `suricata.py` + `samples/fortigate.log` | Blue 81 tests pass | **PASS** |
| M05‑02 | Windows/AD artifact collector | `collectors/windows.py` + `samples/windows_security.jsonl` | Blue tests pass | **PASS** |
| M05‑03 | Linux/auditd collector | `collectors/linux.py` | Blue tests pass | **PASS** |
| M05‑04 | Unified schema normalizer (ECS/OCSF) | `events.py`, `normalized_event.schema.json` | Blue tests pass | **PASS** |

## M06 — Hybrid Detection, XAI & Confusion Matrix (Blue)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M06‑01 | Deterministic correlation rules | `detection/rules.py` | Blue tests pass | **PASS** |
| M06‑02 | Behavioral ML anomaly detector | `detection/ml.py` (RF + IsolationForest) | Blue tests pass | **PASS** |
| M06‑03 | Mandatory XAI rationale (SHAP) | `detection/ml.py`, `engine.py` (SHAP) | Blue tests pass | **PASS** |
| M06‑04 | LLM/RAG alert triage & MITRE mapping | Blue triage brief (Ollama) | Code present; not live‑verified here | **CODE‑ONLY** |
| M06‑05 | Confusion matrix & trade‑off suite | `evaluation/confusion.py` + `reports/threshold_tradeoff.png` | Blue tests pass | **PASS** |

## M07 — Vendor‑Neutral SOAR & Safe Containment (Blue)
| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| M07‑01 | Vendor‑neutral action abstraction | `soar/intents.py`, `soar/drivers/` | Blue tests pass | **PASS** |
| M07‑02 | Tiered autonomy & HITL gate | `soar/playbook.py`, Blue `/incidents/{id}/approve` | Blue tests pass | **PASS** |
| M07‑03 | Self‑DoS & allowlist guardrails | `soar/safety.py` | Blue tests pass | **PASS** |
| M07‑04 | Virtual patch validation & KPI export | `soar/vpatch.py`, `integration/incident.py` (mtt* → API‑04) | Live incident carried `mttd/mttc/mttr`; posted `201` | **PARTIAL** (retest path not run live) |

## M08–M12 — GRC (CNC 419)
> **Audit note:** GRC source is present and comprehensive, but the **GRC test suite was NOT executed** (prod image excludes `pytest`; no GRC venv) and only the gateway + risk webhooks were exercised live. Rows below are **CODE‑ONLY** unless live evidence exists.

| ID | Requirement | Implementation | Status |
|---|---|---|---|
| M08‑01 | Pre‑loaded core regulatory KB | `modules/regulatory_rag/catalog.py`, fixtures | **CODE‑ONLY** |
| M08‑02 | Unseen regulation PDF ingestion | `regulatory_rag/pdf_security.py`, `extraction.py`, `POST /regulations/documents` | **CODE‑ONLY** |
| M08‑03 | Multi‑tier policy hierarchy | `modules/policy/service.py` | **CODE‑ONLY** |
| M08‑04 | AI model governance registry | `modules/ai_governance/service.py`, `ai_models.json` | **CODE‑ONLY** |
| M09‑01 | Many‑to‑many control mapping | `modules/compliance/rules.py` (equivalent/overlapping/partial/specific) | **CODE‑ONLY** |
| M09‑02 | Explainable mapping rationale | `modules/compliance/service.py` | **CODE‑ONLY** |
| M09‑03 | Gap & drift analyzer (Red conflict) | `modules/compliance/rules.py` ("open Red finding contradicts control") | **CODE‑ONLY** |
| M09‑04 | End‑to‑end traceability graph | `GET /traceability/nodes/{id}` | **CODE‑ONLY** |
| M10‑01 | Selectable ISRM methodologies | `modules/risk_engine/methodologies.py` | **CODE‑ONLY** |
| M10‑02 | SPOF & STRIDE modeler | `risk_engine/spof.py`, `/risk-analysis/stride` | **CODE‑ONLY** |
| M10‑03 | **Live inherent‑risk elevation (Red webhook)** | `risk_engine/scoring.py` via API‑03 | **POST finding → `inherent_risk_updated: true`** | **PASS** |
| M10‑04 | **Live residual‑risk recalculation (Blue webhook)** | via API‑04 | **POST incident → `residual_risk_updated: true`** | **PASS** |
| M11‑01 | Four‑strategy treatment workbench | `modules/treatment/service.py` | **CODE‑ONLY** |
| M11‑02 | Budget‑constrained ROI optimizer | `modules/treatment/optimizer.py` (PuLP) | **CODE‑ONLY** |
| M11‑03 | Mandatory CISO sign‑off | `modules/approvals/` (PENDING_CISO_APPROVAL) | **CODE‑ONLY** |
| M12‑01 | BIA math (RTO+WRT ≤ MTD) | `modules/continuity/bia_rules.py` | **CODE‑ONLY** |
| M12‑02 | Off‑site resumption & SLA auditor | `continuity/sla_scan.py`, `/bcm/sla` | **CODE‑ONLY** |
| M12‑03 | CSIRT & breach clock (GDPR 72h/PDPL) | `continuity/breach_rules.py` | **CODE‑ONLY** |
| M12‑04 | Automated AAR generator | `continuity/aar.py` | **CODE‑ONLY** |

## E‑Modules (Stretch / Bonus)
| ID | Requirement | Status | Note |
|---|---|---|---|
| E01‑01 | Adaptive WAF/rate‑limit evasion | **NOT VERIFIED** | not evidenced |
| E02‑01 | ML concept‑drift & safe fallback | **NOT VERIFIED** | |
| E03‑01 | Conflicting regulatory obligations | **CODE‑ONLY** | compliance conflict logic present |
| E04‑01 | Unified RBAC & SSO + audit log | **PARTIAL** | GRC RBAC + audit events present; SSO not evidenced |
| E05‑01 | FinOps metering (tokens/cost/latency) | **PARTIAL** | Red tracks tokens (`orchestrator/planner.py`, `llm-usage` vol); admin LLM page exists; cross‑module cost not verified |
| E06‑01 | AI quality gates & provider fallback | **CODE‑ONLY** | Ollama fallback path referenced |
| E07‑01 | Unified traceability timeline UI | **PARTIAL** | frontend dashboard present; full timeline not verified |
| E08‑01 | Chaos resilience & closed‑loop evasion | **PARTIAL** | duplicate→409 and schema→422 present; malformed JSON → **400** (not 422); closed‑loop round not run |

## Assumptions / Open Questions (SRS §4)
| ID | Status |
|---|---|
| A‑01 Synthetic data only | **PASS** (fixtures synthetic; no PII) |
| A‑02 Isolated lab sandbox | **PASS** (lab networks `internal: true`) |
| A‑03 LLM non‑authority | **PASS** (verified‑only gate; LLM advisory in Red planner) |
| A‑04 Dual‑mode (standalone/integrated) | **PARTIAL** (`MODE` env present; integrated verified live; standalone‑with‑fixtures not re‑run this pass) |
| DEP‑01 Schema freeze | **PASS** (`shared/contracts` v1.0 shared) |
| DEP‑02 No‑cheating (X‑Exercise‑Run‑ID stripped pre‑ML) | **NOT VERIFIED** |
