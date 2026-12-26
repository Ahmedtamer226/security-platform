# CNC 419 — Governance, Risk & Compliance (GRC) Report

**Subsystem:** GRC (`grc/`) · **Status: 19 / 19 mandatory Verified**
**Date:** 2026-12-26 · **Authoritative status:** `docs/srs-compliance-matrix.md`

---

## 1. Overview

GRC is the platform's centre of gravity: it owns the shared asset/identity registry and the four
integration contracts (M01), holds the regulatory knowledge base, maps controls across frameworks,
runs a **pluggable ISRM risk engine** whose inherent risk rises with Red findings and whose residual
risk falls with Blue containment, optimizes treatment under budget, and produces BIA / contingency /
automated AAR outputs. It also hosts the **AI Model Governance** registry that documents every Red
and Blue model's autonomy limits and data-protection posture.

Design principle: **risk is live and traceable.** Posture is computed from real Red findings and Blue
incidents, and every number traces back through a clause → control → policy → evidence → risk chain.

## 2. Requirements delivered

### M08 — Standard-neutral regulatory RAG & AI governance (all Verified)
| ID | Feature | Notes |
|----|---------|-------|
| M08-01 | Pre-Loaded Core Regulatory KB | 7 frameworks seeded; rendered live in Regulatory Library |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | Upload → obligations extracted |
| M08-03 | Multi-Tier Policy Hierarchy Generator | Policy → Standard → SOP |
| M08-04 | AI Model Governance Registry | Every Red/Blue model with autonomy, data-min, fail-safe, ISO 42001/PDPL-GDPR — verified live (administrator) |

### M09 — Cross-framework compliance intelligence
| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| M09-01 | Many-to-Many Control Mapper | **Verified** | Classified mappings |
| M09-02 | Explainable Mapping Rationale | **Verified** | Live Ollama rationale + 2 verbatim clause quotes; unrelated pair rejected; closure audit 2026-12-26 |
| M09-03 | Compliance Gap & Drift Analyzer | **Verified** | Live nuance gap (ISO A.5.15↔NIST AC-3) + drift on a CWE-639 finding; closure audit 2026-12-26 |
| M09-04 | End-to-End Traceability Graph | **Verified** | 642 nodes / 329 edges / 5-hop chain; finding→incident links shown live |

### M10 — Pluggable ISRM & dynamic threat modeling
| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| M10-01 | Selectable ISRM Methodology Engine | **Verified** | Methodology switchable per risk |
| M10-02 | AI-Assisted SPOF & STRIDE Modeler | **Verified** | Live /threat-model: 5 SPOFs + STRIDE per asset over 15 assets; closure audit 2026-12-26 |
| M10-03 | Live Inherent Risk Elevation (Red hook) | **Verified** | API-03 finding → inherent risk ↑ (seen live) |
| M10-04 | Live Residual Risk Recalc (Blue hook) | **Verified** | Real executed containment → dc01 residual 20 → 10 (not simulated) |

### M11 — Budget-constrained risk treatment optimizer (all Verified)
| ID | Feature | Notes |
|----|---------|-------|
| M11-01 | Four-Strategy Treatment Workbench | Mitigate/transfer/avoid/accept |
| M11-02 | Algorithmic Budget-Constrained Optimizer | Optimizes under a budget cap |
| M11-03 | Mandatory HITL CISO Sign-Off | CISO-only approval (separation of duties) |

### M12 — BIA validation, contingency & automated AARs (all Verified)
| ID | Feature | Notes |
|----|---------|-------|
| M12-01 | BIA Timeline & Data-Loss Validator | MTD/RPO validation |
| M12-02 | Off-Site Resumption & SLA Auditor | Resumption SLA checks |
| M12-03 | CSIRT Escalation & Breach Clock | Breach timers + escalation |
| M12-04 | Automated AAR Generator | After-action reviews generated |

## 3. Key design decisions
- **Live, closed-loop risk (M10-03/04):** inherent risk is raised by verified Red findings (API-03);
  residual risk is lowered **only** by a non-simulated executed containment (API-04). Simulated
  containment changes nothing — enforced in `risk_engine/service.py::apply_containment`. Validated
  live on 2026-12-26 (`docs/evidence/populated-stack-2026-12-26/08-M10-04-…`).
- **Separation of duties (M11-03):** `approvals:decide` is CISO-only — not admin — so the human who
  signs off on treatment is distinct from the platform administrator.
- **Governance over AI (M08-04):** the registry records, per model, autonomy limits, output checks,
  data minimisation, fail-safe behaviour and ISO 42001 / PDPL-GDPR assessment — verified live.
- **Traceability-first (M09-04):** every posture figure resolves through a clause→control→policy→
  evidence→risk graph; Red findings, their risks and Blue incidents attach automatically.

## 4. Verification evidence
- **Blue–GRC end-to-end 18/18** in fresh throwaway containers (API-01 p95 52 ms live, API-03 ingest,
  API-04 storage, approval RBAC, restart recovery, idempotency).
- **Seeded-stack GUI pass:** posture, regulatory library, risk write (persisted in DB), gaps &
  traceability, AI governance and the executed-containment residual drop all driven through the
  browser with real data — `docs/populated-stack-acceptance-2026-12-26.md`.
- **Live LLM paths** (`rag.ask`, `policy.generate`, `origin=ai_draft`) verified in
  `docs/llm-application-verification-report.md`.

## 5. Limitations (honest)
All 19 GRC mandatory rows are **Verified**. The three previously-open rows were completed in the final
SRS closure audit (2026-12-26) on the live application path (disposable GRC + a throwaway Ollama
reading secplat's model volume read-only; secplat untouched):
- **M09-02 → Verified:** live Ollama rationale with two verbatim clause quotes; an unrelated pair was
  correctly rejected (discriminates, not keyword-matches).
- **M09-03 → Verified:** both acceptance behaviours — a nuance gap (ISO-27001 A.5.15 ↔ NIST AC-3) and
  drift on an unfixed CWE-639 Red finding.
- **M10-02 → Verified:** the deterministic SPOF/STRIDE `build` (5 SPOFs + STRIDE per asset); the
  AI-suggestion route is an optional, labelled, never-stored enhancement beyond the SRS criterion.

Evidence: `docs/evidence/closure-2026-12-26/`, closure report `docs/capstone/closure-report-remaining-7.md`.
