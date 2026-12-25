# SRS Compliance Matrix — Integrated Red–Blue–GRC Platform

**Source of truth:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (Baseline v2.0, Dr. Muhammad Hataba, Fall 2026).
**Audit date:** 2026-12-25. **Last verification pass:** 2026-12-25. **Method:** each Feature ID mapped to implementing code + tests in the repo, with test suites executed and live model inference observed where noted.

### Verification evidence executed this pass (full detail: `docs/verification-ai-audit-report.md`)
- **Red:** 2941 passed, 1 skipped (`red/.venv` pytest).
- **Blue:** 81 passed, 0 failed, 0 skipped (`blue/.venv` pytest).
- **GRC:** 223 passed, 0 failed, 0 skipped (`grc` container, SQLite + FastAPI TestClient; offline backends).
- **Shared contracts / cross-system integration:** 30 passed (`test_contract_red.py` + `test_contract_validation.py` + `test_integration_loop.py`).
- **Ollama live inference (safe, synthetic, local only):** embed `nomic-embed-text:v1.5` → 768-dim (1541 ms); chat `qwen2.5:3b-instruct-q4_K_M` → structured JSON (8467 ms); planner generate `/api/generate` → valid permutation (4662 ms).
- **Application-level LLM integration (Phase 2 — PASS):** Red planner (`source=llm`), Blue triage (10/10 `ollama:…`), GRC `rag.ask`+`policy.generate` (Ollama embed + Chroma + `origin=ai_draft`) exercised through each app's own code path — `docs/llm-application-verification-report.md`.

### Status vocabulary (evidence-based; a status is never claimed above its evidence)
- **Verified** — code present **and** its automated tests were executed-passing in this pass, and/or live inference / a live lab run observed the behaviour. Where a suite exercised an **offline double** (e.g. GRC RAG with hashing / `DisabledLLM` backends) and the live model path was confirmed only at the **raw Ollama endpoint**, the row says so; where the app's own code path has since been exercised (Phase 2) the row cites `docs/llm-application-verification-report.md`.
- **Integrated** — wired across subsystems through the API gateway, with cross-service **contract/loop tests executed-passing**.
- **Implemented** — implementing code is present and maps to the feature, but **no executed test or live evidence in this pass confirms its acceptance criteria**.
- **Partially implemented** — some acceptance criteria are addressed; others are missing or thin.
- **Not implemented** — no implementing code found.
- **Not verified** — code is present but **no test or live evidence confirms the stated acceptance criterion**.

Evidence paths are repo-relative.

---

## Section 2 — Mandatory Scope (M01–M12)

### M01 — Shared Context, Identity & Cross-Course API Gateway (All • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M01-01 | Synthetic Asset & Identity Registry | P0 | Verified | `grc/app/modules/asset_registry/service.py`, `grc/app/models/asset.py`; `grc/tests/test_api_gateway.py::test_asset_crud_and_audit` | criticality tiers 1–4; CRUD+audit + tier-ordering asserted |
| M01-02 | Asset Criticality API (API-01) | P0 | Integrated | `grc/app/api/assets.py`; contract tests `grc/tests/test_contract_*.py`, `red/tests/contract/` | contract tests pass; verify <500ms SLA in live demo |
| M01-03 | Exercise Correlation Tagging (API-02) | P0 | Integrated | `red/src/red_team/scope/correlation.py`; `blue/tests/unit/test_collectors.py::test_lab_proxy_extracts_api02_into_correlation_only` | DEP-02 (stripped before ML) to prove in defense |
| M01-04 | Verified Findings Ingestion (API-03) | P0 | Integrated | `grc/app/modules/gateway/{finding_service,validation}.py`, `red/src/red_team/grc/client.py`; `grc/tests/test_contract_red.py::test_grc_accepts_red_fixture_findings`, `test_contract_validation.py::test_poc_must_be_verified` | rejects unverified; SARIF+JSON. Cross-system ingestion verified (30 contract/integration tests) |
| M01-05 | Incident & Containment Telemetry (API-04) | P0 | Integrated | `grc/app/api/incidents.py`, `blue/src/blue_team/integration/incident.py`; `grc/tests/test_integration_loop.py::test_closed_loop_single_exercise` | MTTD/MTTC/MTTR; closed-loop verified |
| M01-06 | Role-Based Workspace Separation | P1 | Partially implemented | `grc/app/core/permissions.py`, `grc/app/api/auth.py`, `frontend/` | API RBAC present; unified front-end workspaces (increments 5.1–5.5) **not verified** |

### M02 — Autonomous Recon & Multi-Domain Offensive Engine (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M02-01 | GRC-Driven Target Prioritization | P0 | Verified | `red/src/red_team/recon/targets.py`, `orchestrator/planner.py`; Red suite; advisory-planner live app-path verified (`source=llm`, `docs/llm-application-verification-report.md` §1) | ranks by criticality |
| M02-02 | Web & Session Exploitation | P1 | Verified | `orchestrator/web_session.py`; `tests/unit/test_orchestrator_web_session.py` | XSS, error/boolean/time SQLi, CORS, clickjacking, fixation |
| M02-03 | Business Logic & Access Control | P1 | Verified | `orchestrator/business_logic.py`; Red suite | IDOR, tampering, privilege |
| M02-04 | LLM & ML Endpoint Red Teaming | P1 | Verified | `orchestrator/llm.py`; Red suite | prompt injection, leak, insecure output (offensive probe; does not itself call an LLM) |
| M02-05 | Mobile Backend & API Analyzer | P1 | Verified | `orchestrator/api_mobile.py`; Red suite | BOLA, JWT, debug endpoints |

### M03 — Stateful Attack-Chain Orchestration (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M03-01 | Persistent Session & Memory Store | P0 | Verified | `orchestrator/memory.py`, `recon/session.py`; Red suite | cookies/JWT/endpoints/failed payloads |
| M03-02 | Reflection & Parser Context Inspector | P1 | Verified | `orchestrator/context_inspector.py`; Red suite | sink-context payload mutation (heuristic, not LLM) |
| M03-03 | **Multi-Step Attack Chain Planner** | P1 | Verified | `orchestrator/chain_{planner,stage,links}.py`, `chain_discovery.py`, `lab/chain_attack.py`, `lab/chain_campaign_live.py` | **live lab run**: SQLi-login→BAC, depth-2, cross_account, 0 hallucinated |
| M03-04 | Loop Prevention & Rate Governor | P0 | Verified | `orchestrator/governor.py`; Red suite | step budget, dedupe hash, throttle |

### M04 — Programmatic Verification, Sandboxing & SARIF (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M04-01 | Hard-Coded Target Allowlist | P0 | Verified | `scope/{guard,transport,pinned_backend}.py`; Red suite | transport-level pin before socket |
| M04-02 | Headless Browser & OOB Verifier | P0 | Verified | `poc_replay/`, `live_runner.py` (LiveOobListener); `tests/unit/test_browser_probe.py` | Playwright DOM + OOB HTTP; blind SQLi timing |
| M04-03 | Anti-Hallucination Gate | P0 | Verified | `verification` (replay/promote), `reporting/export_guard.py`; Red suite + live run; cross-checked at GRC (`test_contract_validation.py::test_poc_must_be_verified`) | verified-only; 0% unverified exported |
| M04-04 | Chained JSON & SARIF 2.1.0 Exporter | P1 | Verified | `reporting/sarif.py`, `reporting/finding_builder.py`; Red suite | CWE/STRIDE/MITRE/CVSS + chain_steps |

### M05 — Vendor-Agnostic Telemetry Ingestion & Normalization (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M05-01 | Multi-Vendor Perimeter Collector | P0 | Verified | `blue/src/blue_team/collectors/{fortigate,suricata,lab_proxy}.py`; `test_collectors.py::test_fortigate_dns_and_traffic`, `::test_suricata_alert_with_mitre_metadata` | ≥2 perimeter sources asserted |
| M05-02 | Windows & AD Artifact Collector | P0 | Verified | `blue/src/blue_team/collectors/windows.py`; `test_collectors.py::test_windows_flat_and_evtx_dump_shapes`, `::test_windows_low_signal_ids_are_skipped_and_run_keys_are_persistence` | 4624/4625/4769/4688 |
| M05-03 | Linux Host & Auditd Collector | P0 | Verified | `blue/src/blue_team/collectors/linux.py`; `test_collectors.py::test_linux_auth_sudo_ssh_and_year`, `::test_linux_syslog_arpwatch_and_auditd` | authlog/auditd |
| M05-04 | Unified Schema Normalizer (ECS/OCSF) | P0 | Verified | `blue/src/blue_team/normalizer.py`, `blue/contracts/normalized_event.schema.json`; `test_collectors.py::test_directory_normalization_is_sorted_deduplicated_and_complete`, `tests/contract/test_contracts.py` | canonical event; schema-validated |

### M06 — Hybrid Detection, XAI & Confusion Matrix (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M06-01 | Deterministic Correlation Rule Engine | P1 | Verified | `blue/src/blue_team/detection/rules.py`; `blue/tests/unit/test_detection.py` | Kerberoasting/spray/ARP |
| M06-02 | Behavioral ML Anomaly Detector | P1 | Verified | `blue/src/blue_team/detection/{ml,features,dataset}.py`; `test_detection.py` | balanced dataset |
| M06-03 | Mandatory XAI Rationale Engine | P0 | Verified | `blue/src/blue_team/xai/shapley.py`; `test_detection.py::test_shapley_values_add_up_to_the_score`, `::test_shapley_is_reproducible`, `::test_every_alert_is_explained_and_attack_alerts_found` | SHAP + evidence; values sum to score |
| M06-04 | LLM/RAG Alert Triage & MITRE | P1 | Verified | `blue/src/blue_team/triage/rag.py`; `test_service_and_integration.py::test_retriever_puts_exact_mitre_first`, `::test_template_brief_without_llm_and_fallback_on_llm_error` | TF-IDF MITRE retrieval + fallback suite-verified; **live Ollama chat app-level-verified** — `process_events`→`Triage.brief`, 10/10 alerts `ollama:qwen2.5:3b-instruct-q4_K_M` (`docs/llm-application-verification-report.md` §2) |
| M06-05 | Confusion Matrix & Sensitivity Suite | P0 | Verified | `blue/src/blue_team/evaluation/confusion.py`; `test_service_and_integration.py` | TP/TN/FP/FN, P/R/F1 |

### M07 — Vendor-Neutral SOAR & Safe Containment (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M07-01 | Vendor-Neutral Action Abstraction | P1 | Verified | `blue/src/blue_team/soar/{intents,playbook}.py`; `test_soar.py::test_fortigate_and_ad_drivers_build_real_requests`, `::test_ip_targets_are_strictly_validated` | block IP/isolate/disable |
| M07-02 | Tiered Autonomy & HITL Gate | P0 | Verified | `blue/src/blue_team/soar/{playbook,safety}.py`; `test_soar.py::test_tier_policy`, `::test_iptables_builds_argv_and_runs_only_when_live` | Tier-1/2 pause for approval |
| M07-03 | Self-DoS & Allowlist Guardrails | P0 | Verified | `blue/src/blue_team/soar/safety.py`; `test_soar.py::test_protected_infrastructure_is_always_refused`, `::test_other_targets_refuse_injection` | protected-infra allowlist |
| M07-04 | Virtual Patch Validation & KPI Export | P1 | Integrated + Verified | `blue/src/blue_team/soar/vpatch.py`, `integration/retest.py`; `test_retest_and_kpi.py::test_virtual_patch_turns_vulnerable_into_patched`, `::test_kpi_definitions` | re-test PoCs; mttd/mttc/mttr → GRC |

### M08 — Standard-Neutral Regulatory RAG & AI Governance (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M08-01 | Pre-Loaded Core Regulatory KB | P0 | Verified | `grc/app/modules/regulatory_rag/{catalog,backends}.py`; `grc/tests/test_rag_pure.py` | ISO 27001/42001, PCI, GDPR, NIST, PDPL. Suite uses hashing/memory doubles; **live embed app-level-verified** via `rag.ask` (`embedder=ollama:nomic-embed-text:v1.5`, `store=chroma`; `docs/llm-application-verification-report.md` §3) |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | P1 | Verified | `grc/app/modules/regulatory_rag/{extraction,pdf_security}.py`; `test_api_regulatory.py`, `test_rag_pure.py::test_long_clause_is_split_with_overlap_and_metadata` | clause parsing + citations |
| M08-03 | Multi-Tier Policy Hierarchy Generator | P1 | Verified | `grc/app/modules/policy/service.py`; `test_api_regulatory.py::test_policy_generation_with_model` | Policy→Standard→SOP. Suite uses `DisabledLLM`→template; **live chat app-level-verified** via `POST /policies/generate` → `origin=ai_draft`, 3 levels (`docs/llm-application-verification-report.md` §3) |
| M08-04 | AI Model Governance Registry | P1 | Verified | `grc/app/modules/ai_governance/service.py`; `test_api_regulatory.py::test_ai_model_registry` | ISO 42001/PDPL inventory |

### M09 — Cross-Framework Compliance Intelligence (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M09-01 | Many-to-Many Control Mapper | P1 | Verified | `grc/app/modules/compliance/{rules,service}.py`; `test_phase456_pure.py::test_valid_mappings`, `test_api_phase456.py::test_classified_mappings`, `::test_framework_specific_mapping` | equivalent/overlap classes |
| M09-02 | Explainable Mapping Rationale | P0 | Verified | `grc/app/modules/compliance/service.py` (`candidates()` suggests only; classification needs human rationale+evidence+review); `test_api_phase456.py::test_mapping_without_evidence_or_rationale_is_rejected`, `::test_mapping_review_needs_a_second_person`, `test_phase456_pure.py::test_short_rationale_and_same_framework_rejected` | rationale **not** cosine-only |
| M09-03 | Compliance Gap & Drift Analyzer | P1 | Verified | `grc/app/modules/compliance/service.py` (`gap_analysis()`, `_finding_fixed()`/`set_status()` block "compliant" while an open Red finding contradicts it = cross-system drift); `test_api_phase456.py::test_status_needs_evidence_and_gap_calculation`, `test_phase456_pure.py::test_gap_summary`, `::test_budget_gap_is_reported_not_hidden` | gap + real drift |
| M09-04 | End-to-End Traceability Graph | P1 | Verified | `grc/app/modules/compliance/service.py` (`traceability()` clause→control→policy→Red/Blue evidence→risk, nodes/edges/citations); `test_api_phase456.py::test_traceability_clause_control_policy_evidence_risk` | full graph with authz filter |

### M10 — Pluggable ISRM & Dynamic Threat Modeling (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M10-01 | Selectable ISRM Methodology Engine | P1 | Verified | `grc/app/modules/risk_engine/{methodologies,scoring}.py`; `grc/tests/test_methodologies_and_spof.py`, `test_cvss_and_scoring.py` | OCTAVE/CRAMM/MEHARI/EBIOS/27005 |
| M10-02 | AI-Assisted SPOF & STRIDE Modeler | P1 | Partially implemented | `grc/app/modules/risk_engine/{spof,dashboard}.py`; `test_methodologies_and_spof.py` | SPOF/STRIDE modelling verified, but **deterministic — no LLM** (`methodologies.py`/`scoring.py` state "No LLM … A-03"); SRS "AI-assisted" criterion **not met**. Not AI-verified |
| M10-03 | Live Inherent Risk Elevation (Red hook) | P0 | Integrated | `grc/app/modules/gateway/finding_service.py`, `risk_engine/service.py`; `grc/tests/test_integration_loop.py::test_closed_loop_single_exercise` | ingests M01-04 |
| M10-04 | Live Residual Risk Recalc (Blue hook) | P0 | Integrated | `grc/app/modules/gateway/incident_service.py`, `risk_engine/service.py`; `test_integration_loop.py::test_closed_loop_single_exercise` | ingests M01-05; before/after deltas |

### M11 — Budget-Constrained Risk Treatment Optimizer (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M11-01 | Four-Strategy Treatment Workbench | P1 | Verified | `grc/app/modules/treatment/service.py`; `grc/tests/test_phase456_pure.py`, `test_api_phase456.py` | mitigate/transfer/avoid/accept |
| M11-02 | Algorithmic Budget-Constrained Optimizer | P1 | Verified | `grc/app/modules/treatment/optimizer.py`; `test_phase456_pure.py::test_pulp_matches_exhaustive`, `test_api_phase456.py::test_optimizer_selects_best_portfolio` | real ILP (PuLP + CBC); ILP == brute-force |
| M11-03 | Mandatory HITL CISO Sign-Off | P0 | Verified | `grc/app/modules/approvals/{service,signing}.py`; `test_api_phase456.py::test_ciso_approval_records_rationale_signature_and_audit`, `test_security_and_config.py` | PENDING_CISO_APPROVAL lock |

### M12 — BIA Validation, Contingency & Automated AARs (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M12-01 | BIA Timeline & Data-Loss Validator | P0 | Verified | `grc/app/modules/continuity/{bia_rules,bia_service}.py`; `test_api_phase456.py::test_bia_invariant_valid_and_invalid`, `::test_bia_rpo_is_independent`, `test_phase456_pure.py::test_bia_boundary_equal_is_valid` | RTO+WRT≤MTD invariant; RPO independent |
| M12-02 | Off-Site Resumption & SLA Auditor | P1 | Verified | `grc/app/modules/continuity/{ops_service,sla_scan}.py`; `test_phase456_pure.py::test_sla_scan_compares_with_bia`, `::test_site_recommendation` | cold/warm/hot/mirror; SLA flags |
| M12-03 | CSIRT Escalation & Breach Clock | P1 | Verified | `grc/app/modules/continuity/breach_rules.py`; `test_phase456_pure.py` | GDPR 72h / PDPL |
| M12-04 | Automated AAR Generator | P1 | Verified | `grc/app/modules/continuity/{aar,aar_service}.py`; `test_phase456_pure.py::test_aar_flags_sla_breach_and_detection_gap_with_evidence`, `test_api_phase456.py` | MTTD/MTTC/MTTR vs SLA |

---

## Section 3 — Stretch / Bonus (E01–E08)
| ID | Feature | Pri | Status | Evidence / Notes |
|----|---------|-----|--------|------------------|
| E01-01 | Adaptive WAF & Rate-Limit Evasion (418) | P2 | Not implemented | no 403/429-adaptive encoding path; `governor.py` is throttle-only |
| E02-01 | ML Concept-Drift Detection & Fallback (411) | P2 | Partially implemented | `blue/.../detection/ml.py` has confidence + `low_confidence` flag; explicit drift detector / retrain-or-escalate trigger **not implemented** |
| E03-01 | Conflicting Regulatory Obligations (419) | P2 | Not implemented | no dedicated conflict detector found |
| E04-01 | Unified RBAC & SSO + append-only audit | P2 | Partially implemented | `grc/core/{permissions,audit}.py` present; SSO + cross-portal enforcement **not verified** |
| E05-01 | Commercial FinOps, Metering & Entitlements | P2 | Partially implemented | per-call usage logs exist in Red (`planner.py`), Blue (`rag.py`), GRC (`backends.py`); aggregated unit-economics dashboard missing |
| E06-01 | AI Quality Gates & Provider Fallback | P3 | Not implemented | only deterministic/template fallback exists; no output-quality scoring, single provider (Ollama) |
| E07-01 | Unified End-to-End Traceability Timeline UI | P3 | Not implemented | not found (frontend) |
| E08-01 | Chaos Resilience & Closed-Loop Evasion | P3 | Partially implemented | GRC rejects malformed (HTTP 422) via schema validation; idempotency/replay-queue + evasion round **not implemented** |

---

## Milestone-1 & Report Deliverables (Rubric Dim. 5 — 15 pts/course)
| Deliverable | Status | Evidence / Gap |
|-------------|--------|----------------|
| Frozen JSON Schemas (DEP-01) | Verified | `shared/contracts/schemas/*.schema.json` + `blue/contracts/`; parity tests `red/tests/contract/` + GRC contract suite (30 passed) |
| OpenAPI 3.0 contract | Partially implemented | GRC is FastAPI (runtime `/openapi.json`); no checked-in frozen `openapi.yaml` |
| 1-Page Business Model Canvas | Not implemented | **missing** (SRS §5 template exists; no repo artifact) |
| 3–4 ADRs | Implemented | `docs/adr/ADR-001..009` (9 ADRs) |
| AI FinOps metrics | Partially implemented | per-call usage logs in Red/Blue/GRC; consolidated FinOps numbers for report pending |
| 8–10pp PDF report ×3 (418/411/419) | Not implemented | only `docs/*/milestone-1.md` + GRC phase reports exist |
| Architecture diagram (Red–Blue–GRC flow) | Not verified | no diagram file located; confirm |
| 3 narrated demo videos (3–5 min) | Not implemented | **missing** |
| Division-of-work table | Not implemented | **missing** |
| Reproducible Docker/compose | Verified | `docker-compose.yml` (integrated) stack healthy this pass (grc + ollama + models); `red/lab/` (standalone) |
| Sample JSON/SARIF outputs | Implemented | `shared/fixtures/`, `red/lab/evidence/` (chain finding + SARIF) |

---

## Gap Summary (highest-value first)
1. **Reports (graded 15 pts × 3):** three 8–10pp PDFs, architecture diagram, division-of-work table, 3 demo videos — **not implemented**.
2. **Business Model Canvas** (Milestone-1) — **not implemented**.
3. **OpenAPI 3.0 freeze artifact** (vs runtime-only) for DEP-01 defense.
4. **Integration proof (Rubric Dim. 3, 20 pts):** `test_closed_loop_single_exercise` passes; assemble the end-to-end GRC→Red→Blue→GRC demo evidence for the report.

### Verification limitations (recorded explicitly)
- **Application-level Ollama smoke tests — completed (Phase 2, PASS).** The Blue/GRC suites still exercise the offline doubles, but the live Ollama embed/chat/generate paths are now verified through each app's own code path: Red planner `source=llm`, Blue triage 10/10 `ollama:…`, GRC `rag.ask`/`policy.generate` on Ollama+Chroma with `origin=ai_draft`. Evidence: `docs/llm-application-verification-report.md`.
- **M10-02 is deterministic and does not use an LLM.** `risk_engine/methodologies.py` and `scoring.py` state "No LLM … A-03". It is therefore **Partially implemented**: the SPOF/STRIDE modelling is verified, but the SRS "AI-assisted" acceptance criterion is **not met**. It is **not** labelled AI-verified.
- **Stretch E-modules:** E02 (concept-drift) and E05 (FinOps metering) remain **Partial**; E06 (AI quality gates / provider fallback) remains **Not implemented**; E01/E03/E07 Not implemented; E04/E08 Partial.

> Mandatory core (M01–M12) is now **suite-verified across all three subsystems** (Red 2941 / Blue 81 / GRC 223, 0 failed; 30 contract+integration), with live Ollama inference observed. The dominant remaining work is **graded deliverables**, not net-new engine code; the application-level live LLM smoke tests are now complete (`docs/llm-application-verification-report.md`).
