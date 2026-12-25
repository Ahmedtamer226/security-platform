# SRS Compliance Matrix — Integrated Red–Blue–GRC Platform

**Source of truth:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (Baseline v2.0, Dr. Muhammad Hataba, Fall 2026).
**Audit date:** 2026-12-25. **Method:** each Feature ID mapped to implementing code + tests in the repo.

### Status vocabulary (evidence-based; a status is never claimed above its evidence)
- **Verified** — code present **and** its automated tests were executed-passing in this audit, and/or a live lab run observed the behaviour. *(Only the Red suite — 2941 passed, 1 skipped — and the live chain run were executed this session; see per-row evidence.)*
- **Integrated** — wired across subsystems through the API gateway, with cross-service **contract/loop tests present** in the tree.
- **Implemented** — implementing code is present and maps to the feature, **but its suite was not executed in this audit**, so it is not independently *Verified* here. (A test file may exist — noted — yet "Implemented" deliberately stops short of "Verified".)
- **Partially implemented** — some acceptance criteria are addressed; others are missing or thin.
- **Not implemented** — no implementing code found.
- **Not verified** — code is present but **no test or live evidence in this audit confirms the stated acceptance criterion** (an evidence-status flag, orthogonal to the code being present).

> **Why Red reads "Verified" while Blue/GRC read "Implemented":** only the Red test suite and the live lab chain were *run* during this audit. Blue and GRC ship their own test suites (listed per row) that were **not executed here**; running `blue` and `grc` suites would be the evidence needed to upgrade those rows to *Verified*. The distinction is about **what this audit executed**, not about code maturity. No Blue/GRC row is marked *Verified* without that execution evidence.

Evidence paths are repo-relative.

---

## Section 2 — Mandatory Scope (M01–M12)

### M01 — Shared Context, Identity & Cross-Course API Gateway (All • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M01-01 | Synthetic Asset & Identity Registry | P0 | Implemented | `grc/app/modules/asset_registry/service.py`, `grc/app/models/asset.py` | criticality tiers 1–4; grc suite not run here |
| M01-02 | Asset Criticality API (API-01) | P0 | Integrated | `grc/app/api/assets.py`; contract tests `grc/tests/test_contract_*.py`, `red/tests/contract/` | verify <500ms SLA |
| M01-03 | Exercise Correlation Tagging (API-02) | P0 | Integrated | `red/src/red_team/scope/correlation.py` | DEP-02 (stripped before ML) to prove in defense |
| M01-04 | Verified Findings Ingestion (API-03) | P0 | Integrated | `grc/app/modules/gateway/{finding_service,validation}.py`, `red/src/red_team/grc/client.py`; `red/tests/contract/test_finding_schema_parity.py`, `grc/tests/test_contract_red.py` | rejects unverified; SARIF+JSON. Red export side Verified |
| M01-05 | Incident & Containment Telemetry (API-04) | P0 | Integrated | `grc/app/api/incidents.py`, `blue/src/blue_team/integration/incident.py`; `grc/tests/test_integration_loop.py` | MTTD/MTTC/MTTR |
| M01-06 | Role-Based Workspace Separation | P1 | Partially implemented | `grc/app/core/permissions.py`, `grc/app/api/auth.py`, `frontend/` | API RBAC present; unified front-end workspaces (increments 5.1–5.5) **not verified** |

### M02 — Autonomous Recon & Multi-Domain Offensive Engine (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M02-01 | GRC-Driven Target Prioritization | P0 | Verified | `red/src/red_team/recon/targets.py`, `orchestrator/planner.py`; Red suite | ranks by criticality |
| M02-02 | Web & Session Exploitation | P1 | Verified | `orchestrator/web_session.py`; `tests/unit/test_orchestrator_web_session.py` | XSS, error/boolean/time SQLi, CORS, clickjacking, fixation |
| M02-03 | Business Logic & Access Control | P1 | Verified | `orchestrator/business_logic.py`; Red suite | IDOR, tampering, privilege |
| M02-04 | LLM & ML Endpoint Red Teaming | P1 | Verified | `orchestrator/llm.py`; Red suite | prompt injection, leak, insecure output |
| M02-05 | Mobile Backend & API Analyzer | P1 | Verified | `orchestrator/api_mobile.py`; Red suite | BOLA, JWT, debug endpoints |

### M03 — Stateful Attack-Chain Orchestration (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M03-01 | Persistent Session & Memory Store | P0 | Verified | `orchestrator/memory.py`, `recon/session.py`; Red suite | cookies/JWT/endpoints/failed payloads |
| M03-02 | Reflection & Parser Context Inspector | P1 | Verified | `orchestrator/context_inspector.py`; Red suite | sink-context payload mutation |
| M03-03 | **Multi-Step Attack Chain Planner** | P1 | Verified | `orchestrator/chain_{planner,stage,links}.py`, `chain_discovery.py`, `lab/chain_attack.py`, `lab/chain_campaign_live.py` | **live lab run**: SQLi-login→BAC, depth-2, cross_account, 0 hallucinated |
| M03-04 | Loop Prevention & Rate Governor | P0 | Verified | `orchestrator/governor.py`; Red suite | step budget, dedupe hash, throttle |

### M04 — Programmatic Verification, Sandboxing & SARIF (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M04-01 | Hard-Coded Target Allowlist | P0 | Verified | `scope/{guard,transport,pinned_backend}.py`; Red suite | transport-level pin before socket |
| M04-02 | Headless Browser & OOB Verifier | P0 | Verified | `poc_replay/`, `live_runner.py` (LiveOobListener); `tests/unit/test_browser_probe.py` | Playwright DOM + OOB HTTP; blind SQLi timing |
| M04-03 | Anti-Hallucination Gate | P0 | Verified | `verification` (replay/promote), `reporting/export_guard.py`; Red suite + live run | verified-only; 0% unverified exported |
| M04-04 | Chained JSON & SARIF 2.1.0 Exporter | P1 | Verified | `reporting/sarif.py`, `reporting/finding_builder.py`; Red suite | CWE/STRIDE/MITRE/CVSS + chain_steps |

### M05 — Vendor-Agnostic Telemetry Ingestion & Normalization (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M05-01 | Multi-Vendor Perimeter Collector | P0 | Implemented | `blue/src/blue_team/collectors/{fortigate,suricata,lab_proxy}.py`; `blue/tests/unit/test_collectors.py` | ≥2 sources; blue suite not run here |
| M05-02 | Windows & AD Artifact Collector | P0 | Implemented | `blue/src/blue_team/collectors/windows.py`; `test_collectors.py` | 4624/4625/4769/4688 |
| M05-03 | Linux Host & Auditd Collector | P0 | Implemented | `blue/src/blue_team/collectors/linux.py`; `test_collectors.py` | authlog/auditd |
| M05-04 | Unified Schema Normalizer (ECS/OCSF) | P0 | Implemented | `blue/src/blue_team/normalizer.py`, `blue/contracts/normalized_event.schema.json` | canonical event; contract test present |

### M06 — Hybrid Detection, XAI & Confusion Matrix (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M06-01 | Deterministic Correlation Rule Engine | P1 | Implemented | `blue/src/blue_team/detection/rules.py`; `blue/tests/unit/test_detection.py` | Kerberoasting/spray/ARP |
| M06-02 | Behavioral ML Anomaly Detector | P1 | Implemented | `blue/src/blue_team/detection/{ml,features,dataset}.py`; `test_detection.py` | balanced dataset |
| M06-03 | Mandatory XAI Rationale Engine | P0 | Implemented | `blue/src/blue_team/xai/shapley.py`; `test_detection.py` | SHAP + evidence |
| M06-04 | LLM/RAG Alert Triage & MITRE | P1 | Implemented | `blue/src/blue_team/triage/rag.py`; `test_service_and_integration.py` | ATT&CK + criticality RAG |
| M06-05 | Confusion Matrix & Sensitivity Suite | P0 | Implemented | `blue/src/blue_team/evaluation/confusion.py`; `test_service_and_integration.py` | TP/TN/FP/FN, P/R/F1 |

### M07 — Vendor-Neutral SOAR & Safe Containment (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M07-01 | Vendor-Neutral Action Abstraction | P1 | Implemented | `blue/src/blue_team/soar/{intents,playbook}.py`; `blue/tests/unit/test_soar.py` | block IP/isolate/disable |
| M07-02 | Tiered Autonomy & HITL Gate | P0 | Implemented | `blue/src/blue_team/soar/{playbook,safety}.py`; `test_soar.py` | Tier-1/2 pause for approval |
| M07-03 | Self-DoS & Allowlist Guardrails | P0 | Implemented | `blue/src/blue_team/soar/safety.py`; `test_soar.py` | protected-infra allowlist |
| M07-04 | Virtual Patch Validation & KPI Export | P1 | Integrated | `blue/src/blue_team/soar/vpatch.py`, `integration/retest.py`; `blue/tests/unit/test_retest_and_kpi.py` | re-test PoCs; mttd/mttc/mttr → GRC |

### M08 — Standard-Neutral Regulatory RAG & AI Governance (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M08-01 | Pre-Loaded Core Regulatory KB | P0 | Implemented | `grc/app/modules/regulatory_rag/{catalog,backends}.py`; `grc/tests/test_rag_pure.py` | ISO 27001/42001, PCI, GDPR, NIST, PDPL |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | P1 | Implemented | `grc/app/modules/regulatory_rag/{extraction,pdf_security}.py`; `test_api_regulatory.py` | clause parsing + citations |
| M08-03 | Multi-Tier Policy Hierarchy Generator | P1 | Implemented | `grc/app/modules/policy/service.py`; `test_api_regulatory.py` | Policy→Standard→SOP |
| M08-04 | AI Model Governance Registry | P1 | Implemented | `grc/app/modules/ai_governance/service.py` | ISO 42001/PDPL inventory |

### M09 — Cross-Framework Compliance Intelligence (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M09-01 | Many-to-Many Control Mapper | P1 | Implemented | `grc/app/modules/compliance/{rules,service}.py`, `docs/grc/compliance-mapping.md` | equivalent/overlap classes |
| M09-02 | Explainable Mapping Rationale | P0 | Not verified | `grc/app/modules/compliance/service.py` | confirm rationale ≠ cosine-only |
| M09-03 | Compliance Gap & Drift Analyzer | P1 | Not verified | `grc/app/modules/compliance/service.py` | confirm Red-exploit drift flag |
| M09-04 | End-to-End Traceability Graph | P1 | Not verified | `grc/app/modules/compliance/` | clause→control→SOP→evidence→risk link to confirm |

### M10 — Pluggable ISRM & Dynamic Threat Modeling (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M10-01 | Selectable ISRM Methodology Engine | P1 | Implemented | `grc/app/modules/risk_engine/{methodologies,scoring}.py`; `grc/tests/test_methodologies_and_spof.py` | OCTAVE/CRAMM/MEHARI/EBIOS/27005 |
| M10-02 | AI-Assisted SPOF & STRIDE Modeler | P1 | Implemented | `grc/app/modules/risk_engine/spof.py`; `test_methodologies_and_spof.py` | SPOF + STRIDE |
| M10-03 | Live Inherent Risk Elevation (Red hook) | P0 | Integrated | `grc/app/modules/gateway/finding_service.py`, `risk_engine/service.py`; `grc/tests/test_integration_loop.py` | ingests M01-04 |
| M10-04 | Live Residual Risk Recalc (Blue hook) | P0 | Integrated | `grc/app/modules/gateway/incident_service.py`, `risk_engine/service.py`; `test_integration_loop.py` | ingests M01-05; before/after deltas |

### M11 — Budget-Constrained Risk Treatment Optimizer (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M11-01 | Four-Strategy Treatment Workbench | P1 | Implemented | `grc/app/modules/treatment/service.py`; `grc/tests/test_phase456_pure.py` | mitigate/transfer/avoid/accept |
| M11-02 | Algorithmic Budget-Constrained Optimizer | P1 | Implemented | `grc/app/modules/treatment/optimizer.py`; `test_phase456_pure.py` | knapsack/ILP under cap |
| M11-03 | Mandatory HITL CISO Sign-Off | P0 | Implemented | `grc/app/modules/approvals/{service,signing}.py`; `test_security_and_config.py` | PENDING_CISO_APPROVAL lock |

### M12 — BIA Validation, Contingency & Automated AARs (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M12-01 | BIA Timeline & Data-Loss Validator | P0 | Implemented | `grc/app/modules/continuity/{bia_rules,bia_service}.py`; `grc/tests/test_phase456_pure.py` | RTO+WRT≤MTD invariant; RPO independent |
| M12-02 | Off-Site Resumption & SLA Auditor | P1 | Implemented | `grc/app/modules/continuity/{ops_service,sla_scan}.py`; `test_api_phase456.py` | cold/warm/hot/mirror; SLA flags |
| M12-03 | CSIRT Escalation & Breach Clock | P1 | Implemented | `grc/app/modules/continuity/breach_rules.py`; `test_phase456_pure.py` | GDPR 72h / PDPL |
| M12-04 | Automated AAR Generator | P1 | Implemented | `grc/app/modules/continuity/{aar,aar_service}.py`; `test_api_phase456.py` | MTTD/MTTC/MTTR vs SLA |

---

## Section 3 — Stretch / Bonus (E01–E08)
| ID | Feature | Pri | Status | Evidence / Notes |
|----|---------|-----|--------|------------------|
| E01-01 | Adaptive WAF & Rate-Limit Evasion (418) | P2 | Not implemented | no 403/429-adaptive encoding path; `governor.py` is throttle-only |
| E02-01 | ML Concept-Drift Detection & Fallback (411) | P2 | Partially implemented | `blue/.../detection/ml.py` has confidence; drift/low-confidence safe-escalate **not verified** |
| E03-01 | Conflicting Regulatory Obligations (419) | P2 | Not implemented | no dedicated conflict detector found |
| E04-01 | Unified RBAC & SSO + append-only audit | P2 | Partially implemented | `grc/core/{permissions,audit}.py` present; SSO + cross-portal enforcement **not verified** |
| E05-01 | Commercial FinOps, Metering & Entitlements | P2 | Partially implemented | per-run LLM usage log exists (Red planner); Admin unit-economics UI missing |
| E06-01 | AI Quality Gates & Provider Fallback | P3 | Not implemented | not found |
| E07-01 | Unified End-to-End Traceability Timeline UI | P3 | Not implemented | not found (frontend) |
| E08-01 | Chaos Resilience & Closed-Loop Evasion | P3 | Partially implemented | GRC rejects malformed (HTTP 422) via schema validation; idempotency/replay-queue + evasion round **not implemented** |

---

## Milestone-1 & Report Deliverables (Rubric Dim. 5 — 15 pts/course)
| Deliverable | Status | Evidence / Gap |
|-------------|--------|----------------|
| Frozen JSON Schemas (DEP-01) | Implemented | `shared/contracts/schemas/*.schema.json` + `blue/contracts/`; parity tests `red/tests/contract/` |
| OpenAPI 3.0 contract | Partially implemented | GRC is FastAPI (runtime `/openapi.json`); no checked-in frozen `openapi.yaml` |
| 1-Page Business Model Canvas | Not implemented | **missing** (SRS §5 template exists; no repo artifact) |
| 3–4 ADRs | Implemented | `docs/adr/ADR-001..009` (9 ADRs) |
| AI FinOps metrics | Partially implemented | token usage logged (Red planner); consolidated FinOps numbers for report pending |
| 8–10pp PDF report ×3 (418/411/419) | Not implemented | only `docs/*/milestone-1.md` + GRC phase reports exist |
| Architecture diagram (Red–Blue–GRC flow) | Not verified | no diagram file located; confirm |
| 3 narrated demo videos (3–5 min) | Not implemented | **missing** |
| Division-of-work table | Not implemented | **missing** |
| Reproducible Docker/compose | Implemented | `docker-compose.yml` (integrated), `red/lab/` (standalone); stack brought up this session |
| Sample JSON/SARIF outputs | Implemented | `shared/fixtures/`, `red/lab/evidence/` (chain finding + SARIF) |

---

## Gap Summary (highest-value first)
1. **Reports (graded 15 pts × 3):** three 8–10pp PDFs, architecture diagram, division-of-work table, 3 demo videos — **not implemented**.
2. **Business Model Canvas** (Milestone-1) — **not implemented**.
3. **Execute Blue + GRC suites** to upgrade their rows from *Implemented* to *Verified* (evidence this audit lacks).
4. **M09-02/03/04** acceptance criteria — **not verified** (rationale≠cosine, drift flag, traceability graph).
5. **OpenAPI 3.0 freeze artifact** (vs runtime-only) for DEP-01 defense.
6. **Stretch (E-modules):** E01/E03/E06/E07 not implemented; E02/E04/E05/E08 partial — all P2/P3.
7. **Integration proof (Rubric Dim. 3, 20 pts):** `grc/tests/test_integration_loop.py` exists; assemble the end-to-end GRC→Red→Blue→GRC demo evidence.

> Mandatory core (M01–M12) is **present across all three subsystems**; the Red domain is **Verified** (suite + live run), while Blue and GRC are **Implemented** pending suite execution in a verification pass. The dominant remaining work is **graded deliverables** and **verification/evidence assembly**, not net-new engine code.
