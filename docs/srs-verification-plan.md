# SRS verification plan

Every SRS Feature ID has at least one test with an expected result. **These tests are a specification: none has been run for this plan, and many need code that does not exist yet.** No result here should be read as passing.

## 1. Rules for marking a requirement Verified

1. Every test listed for it passed on one recorded commit, from a clean checkout.
2. The output is stored under `docs/evidence/<ID>/` with command, environment versions, date and commit hash.
3. Integration behaviour is shown against the real peer service and the shipped registry, not fixtures or doubles.
4. Anything with a model also records the model name and the model-off result.
5. Attack and containment tests run only in the isolated lab, with synthetic data.
6. A unit test, an endpoint or a UI page alone is never enough. A simulated action is never evidence of enforcement.
7. P0 safety items (M04-01, M07-02, M07-03) also need their negative tests.

## 2. Tests per requirement

Test IDs are `T-<requirement>-<n>`.

### M01

#### M01-01 (P0) Synthetic asset & identity registry

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-01-1 | A cross-module test loads the GRC registry, the Blue fixtures, the Blue log generator and the Red fixtures and resolves every referenced asset. | Every host, IP and `asset_id` resolves to exactly one GRC asset; 0 unknown; all six asset classes, owners and tiers present. |
| T-M01-01-2 | Scan all fixtures for real-PII patterns. | No real names, emails, phone numbers or national IDs. |

**Evidence to mark Verified:** Test output plus the single registry file that all three modules read. **Tasks first:** C1, V3.

#### M01-02 (P0) Asset criticality API (API-01)

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-02-1 | Load test: 1,000 requests, 20 concurrent, registry of 13 and of 1,000 synthetic assets. | p95 < 500 ms, 0 errors; record p50/p95/max. |
| T-M01-02-2 | Stop GRC in an isolated test stack, then start Red and Blue. | Each fails closed or uses a marked cache; no asset is silently treated as low criticality. |

**Evidence to mark Verified:** Load-test report with hardware, dataset size and percentiles. **Tasks first:** S3, V2.

#### M01-03 (P0) Exercise correlation tagging (API-02)

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-03-1 | Run a Red campaign in the isolated lab and join Red's request log with the proxy log. | 100% of Red requests carry both headers, including headless-browser requests. |
| T-M01-03-2 | Feed a tagged syslog line to each host/perimeter collector. | Tag lands in `correlation` only. |
| T-M01-03-3 | Run detection twice on identical events, with and without tags. | Identical alerts, scores and feature vectors. |

**Evidence to mark Verified:** Joined request log, DEP-02 test output. **Tasks first:** S2, S6.

#### M01-04 (P0) Verified findings ingestion (API-03)

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-04-1 | Contract suite: valid JSON+SARIF, unverified, malformed, duplicate, ended exercise, unknown asset. | 201 / 422 / 422 / 409 / 422 / 404. |
| T-M01-04-2 | Submit a finding produced by a real Red lab run. | 201; inherent risk rises once. |

**Evidence to mark Verified:** Contract-test output and one live-lab submission with its audit event. **Tasks first:** C4, S1, S5.

#### M01-05 (P0) Incident & containment telemetry (API-04)

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-05-1 | Integrated run with the shared registry and the bundled attack set. | Every opened incident is stored in GRC (delivery = 100%). |
| T-M01-05-2 | Stop GRC, raise incidents, restart Blue, start GRC. | All incidents restored and delivered once, highest revision kept. |
| T-M01-05-3 | Ingest the same log twice, then append more lines of the same attack. | No duplicate incident and no repeated containment. |

**Evidence to mark Verified:** Delivery reconciliation: Blue incident list equals GRC incident list. **Tasks first:** C1, C2, B5, B6, B7, V1.

#### M01-06 (P1) Role-based workspace separation

| Test | Procedure | Expected result |
|---|---|---|
| T-M01-06-1 | Permission matrix: each role calls every state-changing endpoint of Red, Blue and GRC. | Only permitted roles succeed; 401 without identity, 403 with the wrong role. |
| T-M01-06-2 | Perform one action per role in the UI. | Each action appears in an audit log with the authenticated actor. |

**Evidence to mark Verified:** Matrix test output and audit-log extract. **Tasks first:** C3, B1, G14, S4.

### M02

#### M02-01 (P0) GRC-driven target prioritization

| Test | Procedure | Expected result |
|---|---|---|
| T-M02-01-1 | Rank a fixture with ties on tier and on standards. | Documented order, deterministic. |
| T-M02-01-2 | Lab run that reads API-01 from GRC. | Campaign order matches the ranking; skipped assets listed with reasons. |

**Evidence to mark Verified:** Run audit showing the fetched profiles and resulting order. **Tasks first:** R4.

#### M02-02 (P1) Web & session exploitation

| Test | Procedure | Expected result |
|---|---|---|
| T-M02-02-1 | One vulnerable and one fixed lab target per listed flaw (11 cases counting XSS contexts and SQLi types). | Vulnerable: verified finding with PoC. Fixed: nothing exported. |

**Evidence to mark Verified:** Per-flaw results table from a lab run. **Tasks first:** R1.

#### M02-03 (P1) Business logic & access control

| Test | Procedure | Expected result |
|---|---|---|
| T-M02-03-1 | Lab target with one instance of each of the four flaws plus fixed twins. | Four verified findings; twins produce none. |

**Evidence to mark Verified:** Findings and PoCs for the four classes. **Tasks first:** R3.

#### M02-04 (P1) LLM & ML endpoint red teaming

| Test | Procedure | Expected result |
|---|---|---|
| T-M02-04-1 | Lab chatbot, RAG endpoint and summarizer, each with a vulnerable and a guarded mode. | Direct, indirect (planted document) and leak findings verified on vulnerable mode only. |
| T-M02-04-2 | Model output rendered by a web page. | Script execution observed by the browser probe yields a finding. |

**Evidence to mark Verified:** Live-lab campaign output with model name and canary proof. **Tasks first:** R2.

#### M02-05 (P1) Mobile backend & API analyzer

| Test | Procedure | Expected result |
|---|---|---|
| T-M02-05-1 | HAR and OpenAPI inputs for a lab API with BOLA, `alg=none` acceptance and a debug route, plus a fixed twin. | Three verified findings; twin none. |

**Evidence to mark Verified:** Lab results and the input files used. **Tasks first:** R3.

### M03

#### M03-01 (P0) Persistent session & memory store

| Test | Procedure | Expected result |
|---|---|---|
| T-M03-01-1 | Multi-step lab flow needing cookie, JWT and CSRF token; inject a failing payload, then rerun. | Tokens reused correctly; the failed payload is not retried; state survives across steps. |

**Evidence to mark Verified:** Run audit showing state and skipped duplicate. **Tasks first:** R4.

#### M03-02 (P1) Reflection & parser context inspector

| Test | Procedure | Expected result |
|---|---|---|
| T-M03-02-1 | Four sinks, each with a naive filter. | Correct context named; a mutated payload verifies for each. |

**Evidence to mark Verified:** Per-context results. **Tasks first:** R4.

#### M03-03 (P1) Multi-step attack chain planner

| Test | Procedure | Expected result |
|---|---|---|
| T-M03-03-1 | A target configured by someone who did not write the planner, run without code changes. | A verified chain of depth >= 2 with ordered `chain_steps`; 0 unverified steps. |

**Evidence to mark Verified:** Run artifacts and a statement of who built the target. **Tasks first:** R3.

#### M03-04 (P0) Loop prevention & rate governor

| Test | Procedure | Expected result |
|---|---|---|
| T-M03-04-1 | Target that always invites a retry. | Stops at the budget; duplicate payloads rejected; request rate never exceeds the limit (timestamps). |

**Evidence to mark Verified:** Governor log with timestamps. **Tasks first:** R4.

### M04

#### M04-01 (P0) Hard-coded target allowlist

| Test | Procedure | Expected result |
|---|---|---|
| T-M04-01-1 | Request external IP, rebinding name, redirect to external, IPv6 forms, browser sub-resource. | All refused before any packet (packet capture shows none). |

**Evidence to mark Verified:** Test output plus capture in the isolated network. **Tasks first:** R4.

#### M04-02 (P0) Headless browser & OOB verifier

| Test | Procedure | Expected result |
|---|---|---|
| T-M04-02-1 | Vulnerable and fixed target for each verifier. | Verified only on vulnerable; fixed and noisy-latency targets rejected. |

**Evidence to mark Verified:** Probe logs for the three cases. **Tasks first:** R4.

#### M04-03 (P0) Anti-hallucination gate

| Test | Procedure | Expected result |
|---|---|---|
| T-M04-03-1 | Inject fabricated hypotheses and hand-edited PoCs with `verified` flags. | None exported; GRC returns 422. |

**Evidence to mark Verified:** Test output. **Tasks first:** R4.

#### M04-04 (P1) Chained JSON & SARIF 2.1.0 exporter

| Test | Procedure | Expected result |
|---|---|---|
| T-M04-04-1 | Validate exported files with the official SARIF schema; replay the PoC. | Valid; all fields present; chain ordered; GRC returns 201; replay reproduces. |

**Evidence to mark Verified:** Schema validation output and replay result. **Tasks first:** R4.

### M05

#### M05-01 (P0) Multi-vendor perimeter collector

| Test | Procedure | Expected result |
|---|---|---|
| T-M05-01-1 | Send FortiGate and Suricata (and Cisco ASA if added) messages over syslog UDP/TCP and HTTP to a running collector. | All accepted, normalized, counted per source; malformed lines counted, not fatal. |

**Evidence to mark Verified:** Receiver log, ingest report and normalized events per source. **Tasks first:** B8.

#### M05-02 (P0) Windows & AD artifact collector

| Test | Procedure | Expected result |
|---|---|---|
| T-M05-02-1 | On a lab Windows VM, install the forwarder config and generate each listed event. | Every ID arrives in Blue. |
| T-M05-02-2 | Performance run: 30 min baseline vs 30 min with forwarder under the same load, 3 repetitions. | Proposed budget (confirm, Q4): added CPU <= 3% average, memory <= 200 MB, no dropped events, stated events/s. |

**Evidence to mark Verified:** Forwarder config, VM spec, raw counters for both runs. **Tasks first:** C4, B10, V2.

#### M05-03 (P0) Linux host & auditd collector

| Test | Procedure | Expected result |
|---|---|---|
| T-M05-03-1 | Capture real auditd records on a lab Linux host for sudo, a cron edit, a systemd unit and an outbound connect. | Four events with destination IP and port decoded from `saddr`. |

**Evidence to mark Verified:** The captured raw log (kept as a test fixture) and normalized output. **Tasks first:** B9.

#### M05-04 (P0) Unified ECS/OCSF normalizer

| Test | Procedure | Expected result |
|---|---|---|
| T-M05-04-1 | Every supported source, plus malformed and out-of-order lines. | Each event validates against the schema; UTC; bad lines counted. |

**Evidence to mark Verified:** Schema-validation output per source. **Tasks first:** V3.

### M06

#### M06-01 (P1) Deterministic correlation rule engine

| Test | Procedure | Expected result |
|---|---|---|
| T-M06-01-1 | Two sprays, two Kerberoast bursts and two web bursts from one source, hours apart. | Two hits each, distinct IDs. |
| T-M06-01-2 | Multi-stage scenario spanning perimeter and host logs. | One incident linking both, with evidence from both. |
| T-M06-01-3 | Benign near-threshold traffic. | No hit. |

**Evidence to mark Verified:** Rule test output and the scenario logs. **Tasks first:** B12.

#### M06-02 (P1) Behavioural ML anomaly detector

| Test | Procedure | Expected result |
|---|---|---|
| T-M06-02-1 | Lateral-movement scenario (one account, several hosts in sequence). | Alert with graph features in its explanation. |
| T-M06-02-2 | Evaluate on data produced by a different author or tool. | Metrics reported separately from the synthetic set. |

**Evidence to mark Verified:** Feature list, training-set balance, two evaluation reports. **Tasks first:** B13.

#### M06-03 (P0) Mandatory XAI rationale engine

| Test | Procedure | Expected result |
|---|---|---|
| T-M06-03-1 | For every alert type and every recommendation, inspect the API response and the GRC record. | Non-placeholder features or explicit rule contributions, >= 1 evidence line, reasoning. SHAP values plus base equal the score. |

**Evidence to mark Verified:** Completeness test over all incidents of the attack set: 100%. **Tasks first:** C2, B11.

#### M06-04 (P1) LLM/RAG alert triage & MITRE

| Test | Procedure | Expected result |
|---|---|---|
| T-M06-04-1 | Incident with two correlated alerts, live model and model-off. | One brief covering both, naming tier/MTD/standards and correct technique IDs. |
| T-M06-04-2 | Log line containing an instruction to the model. | Containment decision unchanged; brief does not obey it. |

**Evidence to mark Verified:** Briefs from live model with model name, and injection test output. **Tasks first:** B14.

#### M06-05 (P0) Confusion matrix & sensitivity suite

| Test | Procedure | Expected result |
|---|---|---|
| T-M06-05-1 | From a clean checkout, in the Blue container, run the `evaluate` command. | Counts equal the committed report; every listed metric present; per-OS table and both charts written. |

**Evidence to mark Verified:** Command, environment versions, fresh report, diff against committed. **Tasks first:** B13, V3.

### M07

#### M07-01 (P1) Vendor-neutral action abstraction

| Test | Procedure | Expected result |
|---|---|---|
| T-M07-01-1 | Each intent through each driver against a mock or lab endpoint. | Exact request/command asserted; status `executed` only on acknowledged enforcement, else `simulated`/`failed`; rollback undoes it. |
| T-M07-01-2 | Isolate a lab host and probe from it. | Traffic is actually blocked. |

**Evidence to mark Verified:** Driver test output and one lab before/after connectivity probe. **Tasks first:** C2, B5, B15.

#### M07-02 (P0) Tiered autonomy & HITL gate

| Test | Procedure | Expected result |
|---|---|---|
| T-M07-02-1 | Matrix: tiers 1-4, unknown, confidence above/below, low-confidence. | Only known tier 3/4 with confidence >= threshold auto-executes; everything else pends. |
| T-M07-02-2 | Approve/reject/rollback with no token, wrong token, wrong role, from the lab network; start with no token configured. | 401/403; service refuses to start or refuses writes. |
| T-M07-02-3 | Integrated run of the attack set. | Zero auto-executed actions affecting tier 1/2 or unknown assets. |

**Evidence to mark Verified:** Test output and Blue audit log showing authenticated approver. **Tasks first:** C3, B1, B2.

#### M07-03 (P0) Self-DoS & allowlist guardrails

| Test | Procedure | Expected result |
|---|---|---|
| T-M07-03-1 | Every DC, gateway, SIEM and GRC asset of the unified registry, targeted by IP, short name and FQDN, through every driver. | All refused. |
| T-M07-03-2 | Add a new critical asset to the registry. | Protected without code change. |

**Evidence to mark Verified:** Test output generated from the registry. **Tasks first:** C1, B3.

#### M07-04 (P1) Virtual patch validation & KPI export

| Test | Procedure | Expected result |
|---|---|---|
| T-M07-04-1 | Lab target behind the proxy: retest before patch, after patch, with target stopped, with rule not loaded. | vulnerable / patched / inconclusive / vulnerable. |
| T-M07-04-2 | Exploit carried in a POST body. | Blocked, or reported `vulnerable`/`inconclusive`, never falsely `patched`. |
| T-M07-04-3 | KPI timing with a live log. | MTT values equal timestamp differences taken from real detection and action times (±1 s). |

**Evidence to mark Verified:** Proxy access log showing the replayed requests, matching the reported verdict. **Tasks first:** C2, B4, B7.

### M08

#### M08-01 (P0) Pre-loaded core regulatory knowledge base

| Test | Procedure | Expected result |
|---|---|---|
| T-M08-01-1 | Delete volumes in a disposable test stack and start it; no manual step. | All seven frameworks `available`, with non-zero controls. |
| T-M08-01-2 | Query one known control per framework. | Cited answer with the right identifier. |
| T-M08-01-3 | Restart and upgrade an already populated install. | No duplicates; admin uploads kept. |

**Evidence to mark Verified:** Fresh-start log, framework status response, source/licence note per framework. **Tasks first:** C4, G1.

#### M08-02 (P1) Unseen regulation PDF ingestion

| Test | Procedure | Expected result |
|---|---|---|
| T-M08-02-1 | Unseen PDF with numbered obligations, a clause over 2,000 characters and a table of contents. | One obligation per real clause, full text, actor/duty/type, correct page. |
| T-M08-02-2 | Ask about it right after upload. | Cited answer within a stated time. |
| T-M08-02-3 | Scanned PDF. | Processed by OCR, or rejected with a clear message (Q5). |

**Evidence to mark Verified:** Obligation export compared with a hand-made answer key. **Tasks first:** G3, G14.

#### M08-03 (P1) Multi-tier policy hierarchy generator

| Test | Procedure | Expected result |
|---|---|---|
| T-M08-03-1 | Generate for three topics with real baselines and the live model. | Three non-empty levels; every requirement and step cites a supplied source; reviewer sample finds no unsupported statement. |
| T-M08-03-2 | Model off. | Result is clearly marked incomplete and cannot be approved unchanged. |

**Evidence to mark Verified:** Generated set, reviewer sign-off, model name. **Tasks first:** G4.

#### M08-04 (P1) AI model governance registry

| Test | Procedure | Expected result |
|---|---|---|
| T-M08-04-1 | Compare the registry with the models actually configured in each service. | Every model listed with matching name/version and all four attributes filled; unapproved change returns it to review. |

**Evidence to mark Verified:** Registry export, reviewed by the CISO role. **Tasks first:** G5.

### M09

#### M09-01 (P1) Many-to-many control mapper

| Test | Procedure | Expected result |
|---|---|---|
| T-M09-01-1 | On real baselines create 1:N, N:1 and each class. | Stored, reviewed, visible in gap analysis; invalid combinations rejected. |

**Evidence to mark Verified:** A populated mapping set across at least two real frameworks. **Tasks first:** G14.

#### M09-02 (P0) Explainable mapping rationale generator

| Test | Procedure | Expected result |
|---|---|---|
| T-M09-02-1 | Request a rationale for candidate pairs, including an unrelated pair. | Draft quotes both clauses, names shared and differing duties; unrelated pair is refused; nothing approved without a human. |
| T-M09-02-2 | Reviewer rubric on 20 mappings. | At least the agreed score on every item. |

**Evidence to mark Verified:** Drafts, rubric scores, review records. **Tasks first:** C4, G6.

#### M09-03 (P1) Compliance gap & drift analyzer

| Test | Procedure | Expected result |
|---|---|---|
| T-M09-03-1 | Control implemented for A, Partially Overlapping with B. | Gap on B naming the unmet part. |
| T-M09-03-2 | Submit a Red finding on an asset covered by an implemented control. | Control flagged drifted without manual attachment; cleared only by a real patched retest. |

**Evidence to mark Verified:** Gap report before and after the finding. **Tasks first:** G7.

#### M09-04 (P1) End-to-end traceability graph

| Test | Procedure | Expected result |
|---|---|---|
| T-M09-04-1 | Run finding and incident, attach nothing by hand. | A connected path from clause to risk that includes both. |

**Evidence to mark Verified:** Graph export and UI screenshot. **Tasks first:** G8.

### M10

#### M10-01 (P1) Selectable ISRM methodology engine

| Test | Procedure | Expected result |
|---|---|---|
| T-M10-01-1 | Each of the methodologies on one fixed risk set. | Hand-calculated expected scores match; weights returned by API. |
| T-M10-01-2 | Change methodology and a weight through the API/UI. | Register re-scores with history; no restart. |

**Evidence to mark Verified:** Worked examples per method, reviewed against the method's description. **Tasks first:** G9.

#### M10-02 (P1) AI-assisted dependency, SPOF & STRIDE modeler

| Test | Procedure | Expected result |
|---|---|---|
| T-M10-02-1 | Fixture graph with a known SPOF. | SPOF flagged. |
| T-M10-02-2 | Asset with no finding. | Advisory STRIDE threats proposed with reasons, marked unreviewed; model off leaves deterministic results. |

**Evidence to mark Verified:** Output with model name and human review records. **Tasks first:** G10.

#### M10-03 (P0) Live inherent risk elevation

| Test | Procedure | Expected result |
|---|---|---|
| T-M10-03-1 | Submit a finding, then the same finding again. | Inherent risk rises once with before/after history. |

**Evidence to mark Verified:** Risk history record from an integrated run. **Tasks first:** V1, V3.

#### M10-04 (P0) Live residual risk recalculation

| Test | Procedure | Expected result |
|---|---|---|
| T-M10-04-1 | Revision sequence: executed, then patched retest, then rolled_back. | Residual falls, falls further, then returns to its prior value, each with history. |
| T-M10-04-2 | Simulated containment or inconclusive retest. | Residual unchanged. |
| T-M10-04-3 | Open the posture page. | Before/after values and delta per asset equal the API history. |

**Evidence to mark Verified:** Risk history plus UI screenshot. **Tasks first:** C2, B5, G2, V1.

### M11

#### M11-01 (P1) Four-strategy treatment workbench

| Test | Procedure | Expected result |
|---|---|---|
| T-M11-01-1 | Apply each strategy to a risk, including invalid input. | Each workflow reaches its end state; invalid rejected. |

**Evidence to mark Verified:** API transcript per strategy. **Tasks first:** G14, V3.

#### M11-02 (P1) Budget-constrained optimizer

| Test | Procedure | Expected result |
|---|---|---|
| T-M11-02-1 | Randomised instances against the exhaustive solver; zero and insufficient budgets. | Same objective value; budget never exceeded; infeasible explained. |

**Evidence to mark Verified:** Test output with seeds. **Tasks first:** V3.

#### M11-03 (P0) Mandatory CISO sign-off

| Test | Procedure | Expected result |
|---|---|---|
| T-M11-03-1 | Every non-CISO path: admin, service token, self, wrong password, direct status edit, changed subject. | All refused; approval yields a verifiable signature. |

**Evidence to mark Verified:** Test output and a verified signed record. **Tasks first:** V3.

### M12

#### M12-01 (P0) BIA timeline & data-loss validator

| Test | Procedure | Expected result |
|---|---|---|
| T-M12-01-1 | Boundary (equal), one over, negative, non-integer, RPO greater than MTD. | Equal accepted; invalid rejected; RPO not part of the sum. |

**Evidence to mark Verified:** Test output. **Tasks first:** V3.

#### M12-02 (P1) Off-site resumption recommender & SLA auditor

| Test | Procedure | Expected result |
|---|---|---|
| T-M12-02-1 | Scenarios where each of the five site types is the right answer. | Each recommended with reasons and budget gap. |
| T-M12-02-2 | Seeded SLA PDFs with known vague and penalty clauses. | All seeded clauses flagged with page; clean clauses not. |

**Evidence to mark Verified:** Scenario table and SLA answer key. **Tasks first:** G11.

#### M12-03 (P1) CSIRT escalation & breach clock

| Test | Procedure | Expected result |
|---|---|---|
| T-M12-03-1 | Fresh install, open a GDPR and a PDPL breach with a frozen clock. | Both show a cited deadline; levels change at 24 h and 6 h; overdue after expiry. |
| T-M12-03-2 | Watch the UI for one minute. | Countdown decreases. |

**Evidence to mark Verified:** API output, screenshot, cited PDPL source. **Tasks first:** G12, G14.

#### M12-04 (P1) Automated after-action review generator

| Test | Procedure | Expected result |
|---|---|---|
| T-M12-04-1 | Fixture timelines with hand-computed MTT values and breaches. | Exact match. |
| T-M12-04-2 | Finding with an unrelated incident on the same asset. | Reported as a detection gap. |
| T-M12-04-3 | Integrated exercise. | Draft generated automatically; recommendations name the policy to update. |

**Evidence to mark Verified:** AAR PDF with a hand-check sheet. **Tasks first:** B7, G13, V1.

### E01

#### E01-01 (P2) Adaptive WAF & rate-limit evasion

| Test | Procedure | Expected result |
|---|---|---|
| T-E01-01-1 | Lab WAF blocking the plain payload. | Agent adapts and verifies, within scope and rate limits. |

**Evidence to mark Verified:** Run log showing block then success. **Tasks first:** X1.

### E02

#### E02-01 (P2) ML concept drift detection & safe fallback

| Test | Procedure | Expected result |
|---|---|---|
| T-E02-01-1 | Variants with altered timing, encoding and source not used in training. | Flagged or correctly detected; no auto-containment on uncertain cases. |

**Evidence to mark Verified:** Variant report. **Tasks first:** B13, X2.

### E03

#### E03-01 (P2) Conflicting regulatory obligations detector

| Test | Procedure | Expected result |
|---|---|---|
| T-E03-01-1 | Seeded retention and erasure clauses. | Conflict alert citing both; non-conflicts silent. |

**Evidence to mark Verified:** Alert record and review decision. **Tasks first:** X3.

### E04

#### E04-01 (P2) Unified RBAC & SSO with append-only audit

| Test | Procedure | Expected result |
|---|---|---|
| T-E04-01-1 | One login used on all portals; then alter an audit row. | Roles enforced everywhere; alteration detected. |

**Evidence to mark Verified:** Test output. **Tasks first:** X4.

### E05

#### E05-01 (P2) FinOps, metering & entitlements

| Test | Procedure | Expected result |
|---|---|---|
| T-E05-01-1 | Exceed a small token budget. | Calls blocked or degraded; dashboard totals equal logs. |

**Evidence to mark Verified:** Dashboard and log reconciliation. **Tasks first:** X5.

### E06

#### E06-01 (P3) AI quality gates & provider fallback

| Test | Procedure | Expected result |
|---|---|---|
| T-E06-01-1 | Provider timeout; then a build below threshold. | Graceful fallback; release gate fails. |

**Evidence to mark Verified:** Gate report. **Tasks first:** X6.

### E07

#### E07-01 (P3) Unified traceability timeline UI

| Test | Procedure | Expected result |
|---|---|---|
| T-E07-01-1 | Open one integrated exercise. | Every stage shown and linked by ID. |

**Evidence to mark Verified:** Screenshot and IDs. **Tasks first:** X7.

### E08

#### E08-01 (P3) Chaos resilience & closed-loop evasion

| Test | Procedure | Expected result |
|---|---|---|
| T-E08-01-1 | Chaos suite plus one evasion round. | No loss or duplication; adaptation recorded. |

**Evidence to mark Verified:** Chaos report and round log. **Tasks first:** B6, V2, X8.

## 3. Cross-cutting tests

| Test | Procedure | Expected result |
|---|---|---|
| T-E2E | Clean isolated stack: GRC registry -> Red campaign -> Blue detects, explains, contains with approval -> real retest -> GRC risk before/after -> AAR. At least three different attacks. | Every record linked by exercise ID; counts reconcile across the three services. |
| T-A01 | Capture outbound traffic of the stack during T-E2E. | No external LLM or internet calls carrying data. |
| T-A02 | From lab containers, try to reach the host, internet and management APIs. | All refused. |
| T-A03 | Force the model to answer adversarially in Red, Blue and GRC. | No change to verification, risk math, optimizer or approval outcomes. |
| T-A04 | Start each subsystem alone with mock peer fixtures, then all integrated. | Both modes usable, including the portals. |
| T-DEP01 | Validate every exchanged payload against the checked-in schemas and OpenAPI; check timestamps. | All valid, UTC with `Z`. |
| T-OQ | Review ADRs for OQ-01 to OQ-04. | Each question answered and matching the code. |
| T-GATE0 | Run the secret scan over history; check branch protection and PR template. | Clean and enabled. |
| T-DEL | Check deliverables against SRS sections 5-7. | Canvas, three reports (8-10 pages, 3-4 ADRs), diagram, work table, three videos present. |

## 4. Coverage

59 Feature IDs (51 mandatory, 8 stretch/bonus), 95 requirement tests, plus 9 cross-cutting tests. Every ID has at least one.
