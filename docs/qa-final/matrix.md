# Feature acceptance matrix

Source inventory extracted from the original PDF, sections 2 and 3. SHA-256 `20ded56733681f274328e5ae981a619069ae8e52fdf64b8a6a4ce42b093f309d`. Short labels and the historical column come from the [prior matrix](../srs-compliance-matrix.md). The historical column is not a fresh test result.

**V** indicates direct evidence for the described principal path in this run. **P** indicates partial evidence. **N** means no fresh functional acceptance. A screenshot may show only the surrounding page or a downstream effect. See the [report](README.md), [route observations](routes.json) and [database and Blue readback](readback.json) for scope.

## Shared deployment update

[Migration 0004](upgrade/comparison.json) retained every original application row. The 16 shared assets and two risks are distinct from the isolated test set. The [browser evidence](upgrade/browser.json) and [authenticated service checks](upgrade/integration.json) supplement the earlier run. Grades refer to demonstrated workflows, not release approval.

## Mandatory features

12 V, 26 P, 13 N

| ID | Feature | Priority | Prior assessment | Now | GUI | Evidence and gap |
|---|---|---|---|---|---|---|
| M01-01 | Synthetic Asset & Identity Registry | P0 | Verified | V | [assets](assets.png) | Registry rendered. 15 isolated assets and four roles. Shared registry rendered 16 assets after upgrade. |
| M01-02 | Asset Criticality API (API-01) | P0 | Verified | V | [assets](assets.png) | API-01 returned all seven SRS fields for 15 assets. Fifty sequential calls had p95 43.3 ms and maximum 48.5 ms. Both deployed services subsequently read 16 profiles. |
| M01-03 | Exercise Correlation Tagging (API-02) | P0 | Verified | P | [exercises](exercises.png) | Five persisted incidents share the imported finding's exercise. Both services read the active exercise. No live stage headers or ML feature-exclusion experiment. |
| M01-04 | Verified Findings Ingestion (API-03) | P0 | Verified | V | [risks](risks.png) | Archived verified JSON with SARIF 2.1.0 accepted (201). Unverified copy refused (422). One finding after restart. GUI shows risk impact only. |
| M01-05 | Incident & Containment Telemetry (API-04) | P0 | Verified | P | [incidents](incidents.png) | Five API-04 creations and five matching rows. Three unmapped addresses withheld. One historical incident preserved in GRC. Live Blue lists empty. Full timing and containment lifecycle unverified. |
| M01-06 | Role-Based Workspace Separation | P1 | Verified | V | [signed](signed.png) | Four GUI roles. Red authorization rejected CISO and analyst. CISO signed a pending decision and logged out. Admin exported audit JSON. Shared session revocation confirmed. Red reads required a separate service credential. |
| M02-01 | GRC-Driven Target Prioritization | P0 | Verified | N | [targets](targets.png) | Profiles accessible. No ranked campaign data in the isolated run store. |
| M02-02 | Web & Session Exploitation | P1 | Verified | N | [operator](operator.png) | No live verification. Campaign authorization tested separately. |
| M02-03 | Business Logic & Access Control | P1 | Verified | N | [operator](operator.png) | No fresh campaign or compatibility verdict. |
| M02-04 | LLM & ML Endpoint Red Teaming | P1 | Verified | P | [risks](risks.png) | Archived leak evidence only. See the M02-04 boundaries in the report. |
| M02-05 | Mobile Backend & API Analyzer | P1 | Verified | N | [targets](targets.png) | No captured traffic workflow revalidated. |
| M03-01 | Persistent Session & Memory Store | P0 | Verified | N | [operator](operator.png) | No new session or memory exercise. |
| M03-02 | Reflection & Parser Context Inspector | P1 | Verified | N | [targets](targets.png) | No fresh context analysis. |
| M03-03 | Multi-Step Attack Chain Planner | P1 | Verified | N | [operator](operator.png) | Chain page opened without run data. |
| M03-04 | Loop Prevention & Rate Governor | P0 | Verified | N | [operator](operator.png) | No runtime governor validation. |
| M04-01 | Hard-Coded Target Allowlist | P0 | Verified | P | [operator](operator.png) | Scope page rendered. No live enforcement test. |
| M04-02 | Headless Browser & OOB Verifier | P0 | Verified | N | [targets](targets.png) | No active verification or callback test. |
| M04-03 | Anti-Hallucination Gate | P0 | Verified | P | [risks](risks.png) | GRC rejected unverified input. Red verification gate itself untested live. |
| M04-04 | Chained JSON & SARIF 2.1.0 Exporter | P1 | Verified | P | [risks](risks.png) | One archived SARIF run persisted. No fresh Red export or populated Red findings view. |
| M05-01 | Multi-Vendor Perimeter Collector | P0 | Implemented | P | [ingest](ingest.png) | 611 FortiGate and 200 Suricata sample records. No live two-sensor capture. |
| M05-02 | Windows & AD Artifact Collector | P0 | Partial | P | [ingest](ingest.png) | 444 Windows sample records. No real AD/Sysmon capture or host overhead measurement. |
| M05-03 | Linux Host & Auditd Collector | P0 | Implemented | P | [ingest](ingest.png) | 34 auth, 17 syslog and five auditd samples. No live Linux capture. |
| M05-04 | Unified Schema Normalizer (ECS/OCSF) | P0 | Verified | V | [events](events.png) | Seven source categories parsed. 58 alert evidence rows, source filter and event drawer rendered. |
| M06-01 | Deterministic Correlation Rule Engine | P1 | Verified | V | [alerts](alerts.png) | Six rule-source alerts plus three ML-source alerts. Eight grouped incidents. |
| M06-02 | Behavioral ML Anomaly Detector | P1 | Verified | P | [evaluation](evaluation.png) | ML-only filter returned three alerts. No fresh training or independent dataset-balance check. |
| M06-03 | Mandatory XAI Rationale Engine | P0 | Verified | P | [xai](xai.png) | All nine alerts had feature explanations. One drawer inspected. All response rationales not audited. |
| M06-04 | LLM/RAG Alert Triage & MITRE | P1 | Verified | P | [mitre](mitre.png) | Ten technique IDs and nine alert briefs. No Blue incident-level brief in this run. Blue did not use the separate Ollama instance. |
| M06-05 | Confusion Matrix & Sensitivity Suite | P0 | Verified | P | [evaluation](evaluation.png) | Evaluation table rendered twelve rows and selector changed. No fresh labeled sensitivity sweep. |
| M07-01 | Vendor-Neutral Action Abstraction | P1 | Verified | P | [incidents](incidents.png) | Containment view populated. No external driver integration exercised. |
| M07-02 | Tiered Autonomy & HITL Gate | P0 | Verified | P | [incidents](incidents.png) | Four pending, three failed and one executed status reported by isolated Blue. No enforcement independently confirmed. |
| M07-03 | Self-DoS & Allowlist Guardrails | P0 | Verified | N | [incidents](incidents.png) | No fresh guardrail challenge. |
| M07-04 | Virtual Patch Validation & KPI Export | P1 | Verified | N | [incidents](incidents.png) | Validation view only. No replay or measured remediation. |
| M08-01 | Pre-Loaded Core Regulatory KB | P0 | Verified | V | [knowledge](knowledge.png) | Seven required baselines indexed on both stacks. Shared startup added 319 chunks and 319 requirements. Regulatory library and retrieval rendered. |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | P1 | Verified | V | [obligations](obligations.png) | Synthetic PDF uploaded via Chromium (202), obligations read (200), two OTHER requirements persisted after import (201). [Shared route restored](upgrade/README.md). Seven baseline summaries returned empty lists. [Isolated positive check](upgrade/isolated-obligations.png) rendered four duties. |
| M08-03 | Multi-Tier Policy Hierarchy Generator | P1 | Verified | V | [policy](policy.png) | Three linked levels returned as drafts and persisted. Content quality needs owner review. |
| M08-04 | AI Model Governance Registry | P1 | Verified | P | [model](model.png) | Four models registered. Read one record. [Migration 0004 verified](upgrade/governance.png). All four legacy models still have empty governance defaults. |
| M09-01 | Many-to-Many Control Mapper | P1 | Verified | P | [mapping](mapping.png) | Manual partial mapping created between QA and ISO logging (201). Many-to-many review lifecycle incomplete. |
| M09-02 | Explainable Mapping Rationale | P0 | Verified | P | [rationale](rationale.png) | AI declined the selected pair as unrelated. Human rationale and evidence submitted. Positive AI rationale unverified. |
| M09-03 | Compliance Gap & Drift Analyzer | P1 | Verified | P | [gaps](gaps.png) | Gap analysis returned 200. No observed drift transition. |
| M09-04 | End-to-End Traceability Graph | P1 | Verified | P | [trace](trace.png) | Requirement graph returned nodes, edges and chain fields. Full lineage across incident and control changes unverified. |
| M10-01 | Selectable ISRM Methodology Engine | P1 | Verified | P | [compare](compare.png) | Comparison returned 200. No independent recalculation under every method. |
| M10-02 | AI-Assisted SPOF & STRIDE Modeler | P1 | Verified | N | [risks](risks.png) | Register viewed. No fresh AI threat-model verification. |
| M10-03 | Live Inherent Risk Elevation (Red hook) | P0 | Verified | V | [posture](posture.png) | API reported inherent risk increase. One high finding joined to a risk scored 20 and persisted across restart. |
| M10-04 | Live Residual Risk Recalc (Blue hook) | P0 | Verified | N | [posture](posture.png) | Isolated residual remained 20. Shared risk register rendered two preserved risks. No qualifying control outcome for that risk. |
| M11-01 | Four-Strategy Treatment Workbench | P1 | Verified | P | [pending](pending.png) | Acceptance submitted and approved. Three remaining strategies not driven. |
| M11-02 | Algorithmic Budget-Constrained Optimizer | P1 | Verified | P | [treatment](treatment.png) | Optimizer returned 200 on a limited portfolio. Multi-plan optimality not validated in GUI. |
| M11-03 | Mandatory HITL CISO Sign-Off | P0 | Verified | V | [signed](signed.png) | Pending acceptance persisted as APPROVED after CISO password confirmation. Two approval events. Policy exceptions were not repeated. |
| M12-01 | BIA Timeline & Data-Loss Validator | P0 | Verified | V | [bia-signed](bia-signed.png) | Valid BIA saved (60 + 30 within 240 minutes, RPO 15). 90 against MTD 60 refused (422). CISO signed. |
| M12-02 | Off-Site Resumption & SLA Auditor | P1 | Verified | P | [recovery](recovery.png) | Site recommendation rendered. SLA document audit not exercised. |
| M12-03 | CSIRT Escalation & Breach Clock | P1 | Verified | P | [review](review.png) | Breach page rendered. No fresh escalation or clock-boundary exercise. |
| M12-04 | Automated AAR Generator | P1 | Verified | P | [review](review.png) | Active exercise draft refused (409). Ending exercise generated one persisted AAR, read in GUI. SLA arithmetic not independently recomputed. |

## Stretch features

0 V, 3 P, 5 N

| ID | Feature | Priority | Prior assessment | Now | GUI | Evidence and gap |
|---|---|---|---|---|---|---|
| E01-01 | Adaptive WAF & Rate-Limit Evasion (418) | P2 | Not implemented | N | - | No fresh acceptance evidence. |
| E02-01 | ML Concept-Drift Detection & Fallback (411) | P2 | Partially implemented | N | [evaluation](evaluation.png) | No concept-drift run. |
| E03-01 | Conflicting Regulatory Obligations (419) | P2 | Not implemented | N | [gaps](gaps.png) | No conflict adjudication test. |
| E04-01 | Unified RBAC & SSO + append-only audit | P2 | Partially implemented | P | [signed](signed.png) | Human roles and audit exercised. SSO and immutability unverified. |
| E05-01 | Commercial FinOps, Metering & Entitlements | P2 | Partially implemented | P | [model](model.png) | Routing page visited. No entitlement or cost reconciliation. |
| E06-01 | AI Quality Gates & Provider Fallback | P3 | Not implemented | N | [knowledge](knowledge.png) | Successful retrieval alone does not establish quality gates or provider fallback. |
| E07-01 | Unified End-to-End Traceability Timeline UI | P3 | Not implemented | N | [trace](trace.png) | Requirement graph only. No unified three-module timeline verified. |
| E08-01 | Chaos Resilience & Closed-Loop Evasion | P3 | Partially implemented | P | - | Malformed and unverified findings rejected. No chaos exercise. |

