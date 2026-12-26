# Complete SRS remediation backlog

**Status:** proposal. No implementation starts until it is approved.
**Basis:** `docs/complete-srs-gap-analysis.md`. Tests are defined in `docs/srs-verification-plan.md`.

## 1. Effort

Person-days for a developer who already knows the module. They are judgement estimates, not measurements, and are good to about ±40%. Defects found by the verification tasks are not included.

| Phase | Person-days | Blue | GRC | Red | Shared |
|---|---|---|---|---|---|
| 0. Shared contracts and decisions (do first) | 6.5 | 0 | 0 | 0 | 6.5 |
| 1. P0 safety and mandatory requirements | 17.5 | 11.5 | 6 | 0 | 0 |
| 2. P0 data integrity and core functionality | 32 | 24 | 8 | 0 | 0 |
| 3. P1 Blue functionality | 18 | 18 | 0 | 0 | 0 |
| 4. P1 GRC functionality | 44.5 | 0 | 44.5 | 0 | 0 |
| 5. Cross-platform integration, Red and repository obligations | 30 | 0 | 1.5 | 19 | 9.5 |
| 6. End-to-end verification and regression | 10 | 0 | 0 | 0 | 10 |
| 7. Stretch and bonus E01-E08 (only if confirmed in scope, Q7) | 39 | 3 | 5 | 5 | 26 |
| 8. Graded deliverables (not Feature IDs) | 10 | 0 | 0 | 0 | 10 |

- **Mandatory scope (phases 0-6): 158.5 person-days** (Blue 53.5, GRC 60, Red 19, Shared 26).
- Stretch/bonus (phase 7): 39. Deliverables (phase 8): 10.
- **Everything: 207.5 person-days.**
- Longest dependency chain in the mandatory scope: 21.5 days (C4 -> G1 -> G6 -> G7 -> G8 -> V3). Owner load, not this chain, sets the calendar: with three developers splitting Shared work evenly, the busiest lane is about 68.6667 person-days.

## 2. Recommended execution order

1. **Week 0:** C4 (ask), C1, C2, C3. Nothing cross-module is safe to build before these.
2. **Immediately, in parallel, no dependencies:** B2 (one-day safety fix), B9, B6, G5, G11, G13, R1, R2, R4.
3. **Safety and mandatory:** B1, B3, G1, B4.
4. **Data integrity:** B5, G2, B7, B8, B11, B10, G6.
5. **Functionality:** Blue B12 -> B13 -> B14, B15. GRC G3, G4, G7 -> G8, G9, G10, G12, G14.
6. **Integration:** S1-S6, R3.
7. **Verification:** V1 -> V2 -> V3, then D1. Phase 7 only if Q7 puts it in scope.

**Lanes.** Blue and GRC work is independent once C1-C3 are frozen. The meeting points are C2 (B5, B11, G2), C3 (B1, S4, G14) and V1.

**Scope risk.** If time is short, keep this order: B2, B1, C1, G1, B4, B5, G2, B3, B6, B7. These close the safety failure, the two false-evidence paths and the broken integration.

## 3. Tasks

### Phase 0: Shared contracts and decisions (do first)

#### C1 · One synthetic organisation registry
**Module:** Shared · **Effort:** 3 pd · **Requirements:** M01-01, M01-05, M07-03 · **Depends on:** none

- **Change:** Make `shared/fixtures/grc/assets.json` the only source. Add the hosts Blue's logs use (with the log IPs, or re-address the generator), aliases/FQDN rules, and a `protected` attribute. Point Blue fixtures, log generator, config and Red fixtures at it.
- **Files likely to change:** `shared/fixtures/grc/assets.json`, `blue/fixtures/api01_assets.json`, `blue/src/blue_team/{samples.py,integration/assets.py}`, `blue/config/blue.yaml`, `shared/fixtures/red/*`, `grc/app/{schemas,models}/asset.py`
- **Acceptance:** Every asset referenced anywhere resolves in GRC.
- **Test plan:** T-M01-01 (see verification plan)

#### C2 · API-04 v1.1 and containment semantics
**Module:** Shared · **Effort:** 2 pd · **Requirements:** M01-05, M06-03, M07-01, M07-04, M10-04 · **Depends on:** none

- **Change:** Agree and record (ADR-010): a `simulated` containment status (or per-action `enforcement`), an evidence list and per-alert XAI in the incident, retest reason/replayer, rollback effect on risk. Regenerate models; version the schema.
- **Files likely to change:** `shared/contracts/schemas/incident.schema.json`, `shared/contracts/models/`, `docs/adr/ADR-010-*.md`, `blue/.../integration/incident.py`, `grc/app/schemas/incident.py`
- **Acceptance:** Schema, both Pydantic mirrors and examples agree; old payload handling defined.
- **Test plan:** Contract parity tests (see verification plan)

#### C3 · Analyst identity and service-auth design
**Module:** Shared · **Effort:** 1 pd · **Requirements:** M01-06, M07-02 · **Depends on:** none

- **Change:** Decide how Blue authenticates humans (recommended: validate GRC session tokens and roles) and how Red's run API does; define fail-closed behaviour and compose variables.
- **Files likely to change:** `docs/adr/ADR-011-*.md`, `.env.example`
- **Acceptance:** Signed-off design before B1.
- **Test plan:** Review (see verification plan)

#### C4 · Put the open questions to the instructor
**Module:** Shared · **Effort:** 0.5 pd · **Requirements:** M08-01, M09-02, M05-02, M01-04 · **Depends on:** none

- **Change:** Send Q1-Q8 from the gap analysis; record answers.
- **Files likely to change:** `docs/`
- **Acceptance:** Written answers or a documented assumption for each.
- **Test plan:** - (see verification plan)

### Phase 1: P0 safety and mandatory requirements

#### B1 · Fail-closed authentication on Blue
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M07-02, M01-06 · **Depends on:** C3

- **Change:** Require identity on every write and on evidence reads; take `approved_by` from the identity, not the body; refuse to start integrated mode without auth; restrict CORS; keep the API off the lab network or block it there.
- **Files likely to change:** `blue/src/blue_team/{api.py,config.py,service.py}`, `blue/docker-compose.blue.yml`, `frontend/src/api/blue.ts`
- **Acceptance:** No unauthenticated state change from any network.
- **Test plan:** T-M07-02, T-M01-06 (see verification plan)

#### B2 · Unknown targets always need approval
**Module:** Blue · **Effort:** 1 pd · **Requirements:** M07-02 · **Depends on:** none

- **Change:** Treat unmatched assets as approval-required (never tier 4 auto); raise a visible 'unregistered asset' flag and still report it to GRC.
- **Files likely to change:** `blue/config/blue.yaml`, `blue/src/blue_team/soar/{playbook,safety}.py`, `service.py`
- **Acceptance:** No automatic action on an unknown asset.
- **Test plan:** T-M07-02 (see verification plan)

#### B3 · Protected allowlist from the registry
**Module:** Blue · **Effort:** 1.5 pd · **Requirements:** M07-03 · **Depends on:** C1

- **Change:** Derive protected DCs, gateways, SIEM/GRC from registry attributes plus config; check the resolved IP and all names for every intent kind.
- **Files likely to change:** `blue/src/blue_team/soar/safety.py`, `config/blue.yaml`, `integration/assets.py`
- **Acceptance:** Every critical asset refused by any alias.
- **Test plan:** T-M07-03 (see verification plan)

#### G1 · Pre-loaded regulatory baselines
**Module:** GRC · **Effort:** 6 pd · **Requirements:** M08-01 · **Depends on:** C4

- **Change:** Ship licence-safe structured baselines (public text for GDPR/NIST/PDPL where permitted; own-words control identifiers and summaries for ISO/PCI) and an idempotent loader run on first start.
- **Files likely to change:** new `shared/fixtures/grc/baselines/`, `grc/app/database/init_db.py`, `modules/regulatory_rag/{catalog,service}.py`, `modules/compliance/service.py`
- **Acceptance:** Fresh start shows seven available frameworks with citations; sources and licences recorded.
- **Test plan:** T-M08-01 (see verification plan)

#### B4 · Real PoC re-test against deployed rules
**Module:** Blue · **Effort:** 6 pd · **Requirements:** M07-04 · **Depends on:** C2

- **Change:** Run the shared replay engine through the lab proxy with a scope guard; keep the twin only as a labelled standalone mode that can never yield `patched`/`resolved` in integrated mode; handle request bodies or return inconclusive.
- **Files likely to change:** `blue/src/blue_team/integration/retest.py`, `service.py`, `blue/Dockerfile`, `lab/proxy/`
- **Acceptance:** No `patched` without requests seen at the proxy.
- **Test plan:** T-M07-04 (see verification plan)

### Phase 2: P0 data integrity and core functionality

#### B5 · Truthful containment status
**Module:** Blue · **Effort:** 2 pd · **Requirements:** M07-01, M01-05, M10-04 · **Depends on:** C2

- **Change:** `executed` only for acknowledged enforcement; report partial results per driver.
- **Files likely to change:** `blue/src/blue_team/service.py`, `soar/drivers/`
- **Acceptance:** A dry-run-only action is never `executed`.
- **Test plan:** T-M07-01 (see verification plan)

#### G2 · Correct residual recalculation and show deltas
**Module:** GRC · **Effort:** 4 pd · **Requirements:** M10-04 · **Depends on:** C2

- **Change:** Re-evaluate on every revision (patched retest, rollback), ignore simulated; add before/after per asset to API and posture page.
- **Files likely to change:** `grc/app/modules/gateway/incident_service.py`, `risk_engine/{service,scoring,dashboard}.py`, `frontend/src/workspaces/grc/pages/PosturePage.tsx`
- **Acceptance:** History matches the revision sequence; UI shows deltas.
- **Test plan:** T-M10-04 (see verification plan)

#### B6 · Durable state, resend queue, findings polling
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M01-05, E08-01 · **Depends on:** none

- **Change:** Reload incidents and alerts on start, flush the outbox on start and periodically, poll findings every 30 s, handle 409.
- **Files likely to change:** `blue/src/blue_team/{service.py,api.py}`, `integration/grc_client.py`
- **Acceptance:** No loss across restart or outage.
- **Test plan:** T-M01-05 (see verification plan)

#### B7 · Live, incremental, idempotent ingestion
**Module:** Blue · **Effort:** 5 pd · **Requirements:** M01-05, M07-04, M12-04 · **Depends on:** C1, B6

- **Change:** Read the lab log volume in integrated mode, auto-ingest new lines only, keep stable incident identity as evidence grows, take detection time from the clock.
- **Files likely to change:** `blue/docker-compose.blue.yml`, `service.py`, `normalizer.py`
- **Acceptance:** Re-ingest creates nothing new; MTTD reflects actual detection.
- **Test plan:** T-M01-05, T-M07-04 (see verification plan)

#### B8 · Syslog/API receiver and Cisco ASA parser
**Module:** Blue · **Effort:** 5 pd · **Requirements:** M05-01 · **Depends on:** none

- **Change:** Add UDP/TCP syslog and authenticated HTTP intake on an isolated port; add Cisco ASA parsing.
- **Files likely to change:** new `blue/src/blue_team/collectors/{receiver,cisco}.py`, `normalizer.py`, compose
- **Acceptance:** Network-delivered events from two or more vendors.
- **Test plan:** T-M05-01 (see verification plan)

#### B9 · Parse real auditd records
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M05-03 · **Depends on:** none

- **Change:** Group records by event serial; decode `SOCKADDR saddr`; resolve comm/exe; capture systemd changes.
- **Files likely to change:** `blue/src/blue_team/collectors/linux.py`, fixtures
- **Acceptance:** Real captured records yield destination IP and port.
- **Test plan:** T-M05-03 (see verification plan)

#### B10 · Windows forwarder and performance measurement
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M05-02 · **Depends on:** B8

- **Change:** Provide Winlogbeat/WEF configuration with the event-ID filter; measure overhead on a lab VM.
- **Files likely to change:** new `blue/forwarder/`, `docs/blue/`
- **Acceptance:** Events arrive live within the agreed budget.
- **Test plan:** T-M05-02 (see verification plan)

#### B11 · Complete XAI for every detection and recommendation
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M06-03 · **Depends on:** C2

- **Change:** Express rule contributions explicitly, send per-alert explanations and evidence lines, attach a reason to each recommended step.
- **Files likely to change:** `blue/src/blue_team/{detection/engine.py,service.py,triage/rag.py,integration/incident.py}`, `grc/app/schemas/incident.py`
- **Acceptance:** No placeholder anywhere.
- **Test plan:** T-M06-03 (see verification plan)

#### G6 · Mapping rationale generator
**Module:** GRC · **Effort:** 4 pd · **Requirements:** M09-02 · **Depends on:** G1

- **Change:** Draft rationale from both clause texts (local model, cited, refusal for unrelated pairs); human edits and second-person approval stay mandatory.
- **Files likely to change:** `grc/app/modules/compliance/{service,rules}.py`, `api/compliance.py`
- **Acceptance:** Drafts cite both clauses; nothing auto-approved.
- **Test plan:** T-M09-02 (see verification plan)

### Phase 3: P1 Blue functionality

#### B12 · Evaluate every burst and correlate across sources
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M06-01 · **Depends on:** B7

- **Change:** Return all non-overlapping bursts; link perimeter and host stages into one incident.
- **Files likely to change:** `blue/src/blue_team/detection/{rules,engine}.py`, `service.py`
- **Acceptance:** Repeated attacks each detected.
- **Test plan:** T-M06-01 (see verification plan)

#### B13 · Lateral-movement graph and independent evaluation
**Module:** Blue · **Effort:** 6 pd · **Requirements:** M06-02, M06-05, E02-01 · **Depends on:** B12

- **Change:** Build a host/account graph with features, extend generator and model, add an independently produced test set, rerun the confusion matrix.
- **Files likely to change:** `blue/src/blue_team/detection/{features,ml,dataset}.py`, `samples.py`, `evaluation/confusion.py`, `reports/`
- **Acceptance:** Graph features contribute; both reports published.
- **Test plan:** T-M06-02, T-M06-05 (see verification plan)

#### B14 · Incident-level RAG brief
**Module:** Blue · **Effort:** 3 pd · **Requirements:** M06-04 · **Depends on:** C1, B12

- **Change:** One brief per correlated incident with all alerts and asset context; validate output; widen the MITRE base.
- **Files likely to change:** `blue/src/blue_team/triage/`, `service.py`
- **Acceptance:** Brief covers all alerts and the asset.
- **Test plan:** T-M06-04 (see verification plan)

#### B15 · Vendor drivers: Cisco, Windows Firewall, live senders
**Module:** Blue · **Effort:** 6 pd · **Requirements:** M07-01 · **Depends on:** B5

- **Change:** Add the two drivers; implement FortiGate sender and iptables/AD executors against mocks or lab targets in an enforcement container.
- **Files likely to change:** `blue/src/blue_team/soar/drivers/`, `config/blue.yaml`, `lab/`
- **Acceptance:** At least network and host enforcement observably works.
- **Test plan:** T-M07-01 (see verification plan)

### Phase 4: P1 GRC functionality

#### G3 · Structured obligations with full clause text
**Module:** GRC · **Effort:** 5 pd · **Requirements:** M08-02 · **Depends on:** G1

- **Change:** Join all chunks of a clause, ignore tables of contents, extract actor/duty/type with citation and human review, run on indexing; OCR if Q5 requires.
- **Files likely to change:** `grc/app/modules/regulatory_rag/{extraction,service}.py`, `compliance/service.py`, models
- **Acceptance:** Answer key matched.
- **Test plan:** T-M08-02 (see verification plan)

#### G4 · Policy hierarchy quality and traceability
**Module:** GRC · **Effort:** 2 pd · **Requirements:** M08-03 · **Depends on:** G1

- **Change:** Per-requirement and per-step citations; block approval of empty templates; verify with real baselines.
- **Files likely to change:** `grc/app/modules/policy/service.py`
- **Acceptance:** Every step traceable.
- **Test plan:** T-M08-03 (see verification plan)

#### G5 · AI governance fields and accurate inventory
**Module:** GRC · **Effort:** 2 pd · **Requirements:** M08-04 · **Depends on:** none

- **Change:** Add autonomy limits, data-minimisation assessment, PDPL/GDPR status; correct the entries; record evaluations.
- **Files likely to change:** `grc/app/{models,schemas}/ai_model.py`, `modules/ai_governance/service.py`, `shared/fixtures/grc/ai_models.json`, migration
- **Acceptance:** All four attributes filled for every model.
- **Test plan:** T-M08-04 (see verification plan)

#### G7 · Nuance gaps and automatic drift
**Module:** GRC · **Effort:** 5 pd · **Requirements:** M09-03 · **Depends on:** G1, G6

- **Change:** Derive gaps from overlapping/partial mappings; link findings to controls by asset and weakness and flag drift on receipt; clear only on a real patched retest.
- **Files likely to change:** `grc/app/modules/compliance/service.py`, `gateway/finding_service.py`
- **Acceptance:** Drift appears with no manual step.
- **Test plan:** T-M09-03 (see verification plan)

#### G8 · Automatic evidence links in traceability
**Module:** GRC · **Effort:** 3 pd · **Requirements:** M09-04 · **Depends on:** G7

- **Change:** Add Red/Blue evidence from the automatic links, include SOP level, render the graph.
- **Files likely to change:** `grc/app/modules/compliance/service.py`, `frontend/.../GapsPage.tsx`
- **Acceptance:** Full path without manual attachment.
- **Test plan:** T-M09-04 (see verification plan)

#### G9 · CRAMM, MEHARI, EBIOS and configurable weights
**Module:** GRC · **Effort:** 8 pd · **Requirements:** M10-01 · **Depends on:** C4

- **Change:** Implement three methods with documented assumptions, expose weights, select by API and UI, re-score with history.
- **Files likely to change:** `grc/app/modules/risk_engine/`, `api/risks.py`, `docs/grc/risk-methodology.md`, `RisksPage.tsx`
- **Acceptance:** Worked examples match.
- **Test plan:** T-M10-01 (see verification plan)

#### G10 · AI-assisted STRIDE and SPOF
**Module:** GRC · **Effort:** 4 pd · **Requirements:** M10-02 · **Depends on:** C1

- **Change:** Local model proposes STRIDE threats from the dependency graph; deterministic SPOF stays authoritative; human review.
- **Files likely to change:** `grc/app/modules/risk_engine/{spof,dashboard}.py`, `api/risks.py`
- **Acceptance:** Advisory, reviewed, works with model off.
- **Test plan:** T-M10-02 (see verification plan)

#### G11 · Shared recovery site and SLA answer key
**Module:** GRC · **Effort:** 1.5 pd · **Requirements:** M12-02 · **Depends on:** none

- **Change:** Add the Shared site type and its rules; measure the SLA scanner on seeded documents.
- **Files likely to change:** `grc/app/modules/continuity/{bia_rules,sla_scan}.py`
- **Acceptance:** Five site types reachable.
- **Test plan:** T-M12-02 (see verification plan)

#### G12 · PDPL breach rule and live countdown
**Module:** GRC · **Effort:** 2 pd · **Requirements:** M12-03 · **Depends on:** G1, C4

- **Change:** Seed a cited PDPL rule confirmed by the instructor or the law text; live countdown in UI.
- **Files likely to change:** `grc/app/modules/continuity/{breach_rules,ops_service}.py`, `BreachPage.tsx`
- **Acceptance:** Both regimes count down on a fresh install.
- **Test plan:** T-M12-03 (see verification plan)

#### G13 · Honest detection gaps and confirmed SLAs in AAR
**Module:** GRC · **Effort:** 2 pd · **Requirements:** M12-04 · **Depends on:** none

- **Change:** Match detection by finding/technique and time, not asset only; confirm SLA targets; name the policy to change.
- **Files likely to change:** `grc/app/modules/continuity/{aar,aar_service}.py`, `shared/fixtures/grc/sla_targets.json`
- **Acceptance:** Seeded gap reported.
- **Test plan:** T-M12-04 (see verification plan)

#### G14 · GRC write workflows in the portal and standalone mode
**Module:** GRC · **Effort:** 10 pd · **Requirements:** M01-06, M08-02, M09-01, M11-01, M12-03 · **Depends on:** C3, G1

- **Change:** Upload, mapping/review, risk, treatment, optimizer, approvals, BIA, breach, AAR actions; make GRC usable in standalone mode with mock peer data (A-04).
- **Files likely to change:** `frontend/src/api/`, `frontend/src/workspaces/grc/`, `app/auth/GrcGuard.tsx`, `grc/app/database/init_db.py`
- **Acceptance:** The executive demo runs from the UI alone, in both modes.
- **Test plan:** T-M01-06, T-A04 (see verification plan)

### Phase 5: Cross-platform integration, Red and repository obligations

#### S1 · Accept stand-alone SARIF if required
**Module:** GRC · **Effort:** 1.5 pd · **Requirements:** M01-04 · **Depends on:** C4, C1

- **Change:** If Q1 says yes, add a SARIF media type mapping to the finding model with the same verification rules.
- **Files likely to change:** `grc/app/api/findings.py`, `modules/gateway/`
- **Acceptance:** Pure SARIF accepted or the decision recorded.
- **Test plan:** T-M01-04 (see verification plan)

#### S2 · Correlation proof across all paths
**Module:** Shared · **Effort:** 2 pd · **Requirements:** M01-03 · **Depends on:** B8

- **Change:** Tag every Red path; parse syslog tags in collectors.
- **Files likely to change:** `red/src/red_team/{scope,verification,recon}/`, `blue/.../collectors/`
- **Acceptance:** 100% tagged.
- **Test plan:** T-M01-03 (see verification plan)

#### S3 · API-01 load and outage behaviour
**Module:** Shared · **Effort:** 1.5 pd · **Requirements:** M01-02 · **Depends on:** C1

- **Change:** Load test and stale/unreachable handling.
- **Files likely to change:** tests; `blue/.../grc_client.py`, `red/.../grc/client.py`
- **Acceptance:** p95 < 500 ms.
- **Test plan:** T-M01-02 (see verification plan)

#### S4 · Role enforcement and audit across Red and Blue
**Module:** Shared · **Effort:** 3 pd · **Requirements:** M01-06 · **Depends on:** B1

- **Change:** Apply C3 to Red's run API and UI; authenticated actor in every audit line.
- **Files likely to change:** `red/src/red_team/service/run_api.py`, `frontend/`
- **Acceptance:** Permission matrix passes.
- **Test plan:** T-M01-06 (see verification plan)

#### R1 · Turn web weaknesses into verified exploits
**Module:** Red · **Effort:** 6 pd · **Requirements:** M02-02 · **Depends on:** none

- **Change:** Extend PoC evidence types (ADR) for SQL error, header, content-diff and session facts; add probes and exports.
- **Files likely to change:** `shared/contracts/`, `red/src/red_team/{orchestrator/web_session.py,verification/,reporting/}`, `grc` validation
- **Acceptance:** All listed flaws exported when real.
- **Test plan:** T-M02-02 (see verification plan)

#### R2 · Indirect injection, RAG and summarizer targets, output sink
**Module:** Red · **Effort:** 6 pd · **Requirements:** M02-04 · **Depends on:** none

- **Change:** Add targets and probes; prove insecure output through the browser probe.
- **Files likely to change:** `red/lab/chatbot/`, `red/src/red_team/orchestrator/{llm,hypotheses}.py`
- **Acceptance:** Vulnerable/guarded pairs behave as expected.
- **Test plan:** T-M02-04 (see verification plan)

#### R3 · Unseen-target, business-logic and API proofs
**Module:** Red · **Effort:** 4 pd · **Requirements:** M02-03, M02-05, M03-03 · **Depends on:** C4

- **Change:** Build a blind target; fix what it exposes; add GraphQL if Q2 requires.
- **Files likely to change:** `red/lab/`, `red/src/red_team/`
- **Acceptance:** Verified results on a target not used in development.
- **Test plan:** T-M02-03, T-M02-05, T-M03-03 (see verification plan)

#### R4 · Independent re-verification of remaining Red requirements
**Module:** Red · **Effort:** 3 pd · **Requirements:** M02-01, M03-01, M03-02, M03-04, M04-01, M04-02, M04-03, M04-04 · **Depends on:** none

- **Change:** Run the listed tests, fix failures (not estimated), record evidence.
- **Files likely to change:** `red/tests/`, `red/lab/evidence/`
- **Acceptance:** Each has current evidence.
- **Test plan:** T-M03-*, T-M04-* (see verification plan)

#### S5 · Frozen OpenAPI, CI, secret scanning, repo rules
**Module:** Shared · **Effort:** 2 pd · **Requirements:** M01-04 · **Depends on:** C2

- **Change:** Check in `openapi.yaml`; CI running all suites and contract parity; gitleaks; PR template; branch protection.
- **Files likely to change:** `shared/contracts/`, `.github/`
- **Acceptance:** CI green; secret scan clean.
- **Test plan:** T-DEP01, T-GATE0 (see verification plan)

#### S6 · Record OQ-01, OQ-02, OQ-04 and assumption evidence
**Module:** Shared · **Effort:** 1 pd · **Requirements:** M01-03 · **Depends on:** C4

- **Change:** ADRs for LLM routing/budget, loop control, conflict presentation; DEP-02 and A-03 proof.
- **Files likely to change:** `docs/adr/`
- **Acceptance:** Each OQ answered.
- **Test plan:** T-OQ, T-A03 (see verification plan)

### Phase 6: End-to-end verification and regression

#### V1 · Integrated end-to-end suite on the real registry
**Module:** Shared · **Effort:** 5 pd · **Requirements:** M01-05, M10-03, M10-04, M12-04 · **Depends on:** B7, G2, B4, S4

- **Change:** Automate GRC -> Red -> Blue -> GRC -> AAR in an isolated stack with at least three attacks.
- **Files likely to change:** new `tests/e2e/`, a test compose file
- **Acceptance:** Green from a clean checkout.
- **Test plan:** T-E2E (see verification plan)

#### V2 · Performance and failure tests
**Module:** Shared · **Effort:** 2 pd · **Requirements:** M01-02, M05-02, E08-01 · **Depends on:** V1, S3, B10

- **Change:** Load, outage, restart, duplicate and malformed cases.
- **Files likely to change:** `tests/`
- **Acceptance:** Budgets met.
- **Test plan:** T-M01-02, T-M05-02 (see verification plan)

#### V3 · Evidence pack and matrix update
**Module:** Shared · **Effort:** 3 pd · **Requirements:** M01-01, M06-05, M11-01, M11-02, M11-03, M12-01, M10-03, M05-04 · **Depends on:** V1, V2, G3, G4, G5, G8, G9, G10, G11, G12, G13, G14, B9, B11, B13, B14, B15, R1, R2, R3, R4

- **Change:** Run the whole verification plan, store outputs with commit hash, then update the compliance matrix.
- **Files likely to change:** `docs/evidence/`, `docs/srs-compliance-matrix.md`
- **Acceptance:** No requirement marked Verified without a stored result.
- **Test plan:** All (see verification plan)

### Phase 7: Stretch and bonus E01-E08 (only if confirmed in scope, Q7)

#### X1 · Adaptive evasion
**Module:** Red · **Effort:** 5 pd · **Requirements:** E01-01 · **Depends on:** R1

- **Change:** Detect 403/429 and adapt.
- **Files likely to change:** `red/src/red_team/orchestrator/`
- **Acceptance:** Adapts within limits.
- **Test plan:** T-E01-01 (see verification plan)

#### X2 · Drift monitoring and variant evidence
**Module:** Blue · **Effort:** 3 pd · **Requirements:** E02-01 · **Depends on:** B13

- **Change:** Variant suite and drift signal.
- **Files likely to change:** `blue/.../detection/`
- **Acceptance:** Safe escalation.
- **Test plan:** T-E02-01 (see verification plan)

#### X3 · Regulatory conflict detector
**Module:** GRC · **Effort:** 5 pd · **Requirements:** E03-01 · **Depends on:** G3

- **Change:** Detect and present conflicts.
- **Files likely to change:** `grc/app/modules/compliance/`
- **Acceptance:** Both citations shown.
- **Test plan:** T-E03-01 (see verification plan)

#### X4 · SSO and tamper-evident audit
**Module:** Shared · **Effort:** 6 pd · **Requirements:** E04-01 · **Depends on:** S4

- **Change:** Central login, hash-chained audit.
- **Files likely to change:** `grc/app/core/`, services
- **Acceptance:** Tampering detected.
- **Test plan:** T-E04-01 (see verification plan)

#### X5 · FinOps aggregation and budgets
**Module:** Shared · **Effort:** 4 pd · **Requirements:** E05-01 · **Depends on:** none

- **Change:** Aggregate, price, enforce.
- **Files likely to change:** services, Admin UI
- **Acceptance:** Budget enforced.
- **Test plan:** T-E05-01 (see verification plan)

#### X6 · Quality gates and provider queuing
**Module:** Shared · **Effort:** 4 pd · **Requirements:** E06-01 · **Depends on:** S5

- **Change:** Thresholds in CI, queue on timeout.
- **Files likely to change:** services, CI
- **Acceptance:** Gate blocks a bad build.
- **Test plan:** T-E06-01 (see verification plan)

#### X7 · Trace timeline UI
**Module:** Shared · **Effort:** 5 pd · **Requirements:** E07-01 · **Depends on:** V1

- **Change:** One linked view.
- **Files likely to change:** `frontend/`
- **Acceptance:** All stages linked.
- **Test plan:** T-E07-01 (see verification plan)

#### X8 · Chaos suite and evasion round
**Module:** Shared · **Effort:** 7 pd · **Requirements:** E08-01 · **Depends on:** V1, X1

- **Change:** Fault injection and a recorded round.
- **Files likely to change:** `tests/`, lab
- **Acceptance:** No loss; adaptation shown.
- **Test plan:** T-E08-01 (see verification plan)

### Phase 8: Graded deliverables (not Feature IDs)

#### D1 · Reports, canvas, diagram, work table, videos
**Module:** Shared · **Effort:** 10 pd · **Requirements:** none (SRS sections 5-7) · **Depends on:** V3

- **Change:** Three 8-10 page reports with 3-4 ADRs and FinOps metrics, Business Model Canvas, architecture diagram, division of work, three 3-5 minute videos.
- **Files likely to change:** `docs/`
- **Acceptance:** Meets SRS sections 5-7.
- **Test plan:** T-DEL (see verification plan)

## 4. Requirement to task map

| Requirement | Priority | Status | Tasks |
|---|---|---|---|
| M01-01 | P0 | Partial | C1, V3 |
| M01-02 | P0 | Not verified | S3, V2 |
| M01-03 | P0 | Not verified | S2, S6 |
| M01-04 | P0 | Implemented | C4, S1, S5 |
| M01-05 | P0 | Partial | C1, C2, B5, B6, B7, V1 |
| M01-06 | P1 | Partial | C3, B1, G14, S4 |
| M02-01 | P0 | Implemented | R4 |
| M02-02 | P1 | Partial | R1 |
| M02-03 | P1 | Not verified | R3 |
| M02-04 | P1 | Partial | R2 |
| M02-05 | P1 | Not verified | R3 |
| M03-01 | P0 | Not verified | R4 |
| M03-02 | P1 | Not verified | R4 |
| M03-03 | P1 | Not verified | R3 |
| M03-04 | P0 | Not verified | R4 |
| M04-01 | P0 | Not verified | R4 |
| M04-02 | P0 | Not verified | R4 |
| M04-03 | P0 | Not verified | R4 |
| M04-04 | P1 | Not verified | R4 |
| M05-01 | P0 | Partial | B8 |
| M05-02 | P0 | Partial | C4, B10, V2 |
| M05-03 | P0 | Partial | B9 |
| M05-04 | P0 | Implemented | V3 |
| M06-01 | P1 | Partial | B12 |
| M06-02 | P1 | Partial | B13 |
| M06-03 | P0 | Partial | C2, B11 |
| M06-04 | P1 | Partial | B14 |
| M06-05 | P0 | Implemented | B13, V3 |
| M07-01 | P1 | Partial | C2, B5, B15 |
| M07-02 | P0 | Partial | C3, B1, B2 |
| M07-03 | P0 | Partial | C1, B3 |
| M07-04 | P1 | Partial | C2, B4, B7 |
| M08-01 | P0 | Not implemented | C4, G1 |
| M08-02 | P1 | Partial | G3, G14 |
| M08-03 | P1 | Not verified | G4 |
| M08-04 | P1 | Partial | G5 |
| M09-01 | P1 | Implemented | G14 |
| M09-02 | P0 | Partial | C4, G6 |
| M09-03 | P1 | Partial | G7 |
| M09-04 | P1 | Partial | G8 |
| M10-01 | P1 | Partial | G9 |
| M10-02 | P1 | Partial | G10 |
| M10-03 | P0 | Implemented | V1, V3 |
| M10-04 | P0 | Partial | C2, B5, G2, V1 |
| M11-01 | P1 | Implemented | G14, V3 |
| M11-02 | P1 | Implemented | V3 |
| M11-03 | P0 | Implemented | V3 |
| M12-01 | P0 | Implemented | V3 |
| M12-02 | P1 | Partial | G11 |
| M12-03 | P1 | Partial | G12, G14 |
| M12-04 | P1 | Not verified | B7, G13, V1 |
| E01-01 | P2 | Not implemented | X1 |
| E02-01 | P2 | Partial | B13, X2 |
| E03-01 | P2 | Not implemented | X3 |
| E04-01 | P2 | Partial | X4 |
| E05-01 | P2 | Partial | X5 |
| E06-01 | P3 | Partial | X6 |
| E07-01 | P3 | Not implemented | X7 |
| E08-01 | P3 | Partial | B6, V2, X8 |
