# Complete SRS gap analysis

**Date:** 2026-12-25 · **Commit:** `cedbb4d` on `p2/chain-links`, plus the uncommitted working tree
**Authoritative source:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (v2.0)
**Companions:** `docs/complete-srs-remediation-backlog.md` (what to do), `docs/srs-verification-plan.md` (how to prove it).
`docs/blue-grc-srs-audit.md` and `docs/srs-compliance-matrix.md` were read and left unchanged.

## 1. How to read this

| Status | Meaning here |
|---|---|
| Implemented | The code does what the requirement says. It is NOT yet Verified: that needs the evidence in the verification plan. |
| Partial | Some of the requirement's own wording is not met. |
| Not implemented | The required thing does not exist. |
| Not verified | The code appears to cover it, but the acceptance behaviour is unproven. |

**Basis** says how each verdict was reached. "Executed" rests on the 2026-12-25 audit runs (Blue 81 and GRC 223 tests passed then) or, for M06-05, on a recomputation in this pass. "Code reading" findings were not reproduced. "Limited inspection" rows (mostly Red and stretch) rest on file presence and earlier reports.
No tests, attacks, ingestion or containment were run for this document, apart from the in-memory recomputation of the detector metrics (synthetic data, nothing written).

## 2. Counts

| Set | Total | Implemented | Partial | Not implemented | Not verified |
|---|---|---|---|---|---|
| Blue M05-M07 | 13 | 2 | 11 | 0 | 0 |
| GRC M08-M12 | 19 | 6 | 10 | 1 | 2 |
| Shared M01 | 6 | 1 | 3 | 0 | 2 |
| Red M02-M04 | 13 | 1 | 2 | 0 | 10 |
| **Mandatory M01-M12** | 51 | 10 | 26 | 1 | 14 |
| Stretch/bonus E01-E08 | 8 | 0 | 5 | 3 | 0 |
| **All** | 59 | 10 | 31 | 4 | 14 |

| Priority (mandatory) | Total | Implemented | Partial | Not implemented | Not verified |
|---|---|---|---|---|---|
| P0 | 25 | 7 | 10 | 1 | 7 |
| P1 | 26 | 3 | 16 | 0 | 7 |

No requirement has a complete stored evidence pack, so **none should be claimed Verified against this plan yet**.

## 3. Disputed and uncertain classifications

| ID | Judgment |
|---|---|
| M07-02 | **Partial as a description, FAIL for acceptance.** The gate code exists and works for known assets, so "Not implemented" would be wrong. But the P0 guarantee ("approval before isolating tier 1/2") is broken in the shipped configuration and approval is unauthenticated. Treat it as the most serious open item and never report it as mostly working. If the grader has no pass/fail column, mark it Not implemented. |
| M07-04 | **Partial is accurate only because the KPI export half works.** The re-test half is not implemented: a simulator that sends no packet is what runs. Say both when reporting it. |
| M06-01 | **Partial** (the audit said "Met with a defect"; the matrix says Verified). Silently missing a repeated attack is a failure to detect a known signature. |
| M06-05 | **Implemented and independently reproducible.** Retrained and re-evaluated in memory twice: identical runs, and rules, ML, hybrid, sweep and per-attack figures equal to `blue/reports/confusion_matrix.json`. Limits: same generator for train and test; host venv, not the container. |
| M05-02 | Needs a before/after measurement on a real Windows VM: CPU, memory, events per second, drops, with the forwarder configuration and repetitions. The SRS gives no threshold (Q4). |
| M08-01 | Acceptance is about a **fresh install**: all seven baselines indexed with no manual upload. A populated install proves only that upload works. The SRS says "structured control baselines", which supports shipping licence-safe structured controls instead of copyrighted full text (Q8). |
| M08-03 | **Not sufficient as evidence.** Structure is right; output on real framework text is unproven and the model-off path yields empty skeletons. |
| M09-02 | **Partial** (matrix says Verified). The SRS names a rationale *Generator*; today a person writes it. Confirm with Q6. |
| M12-04 | **Not verified.** Generator works, but it can hide detection gaps and its inputs from Blue are not trustworthy yet. |
| M01-02 | Needs load evidence (percentiles at realistic size) and consumer behaviour when GRC is down. |
| M01-03 | Needs a live join of Red's requests with proxy logs, syslog-tag handling, and the with/without-tags DEP-02 test. |

## 4. Statuses in the current matrix that are inaccurate or unsupported

The matrix was not edited. These need changing at the next update (task V3):

| ID | Matrix says | This analysis | Why |
|---|---|---|---|
| M01-01 | Verified | Partial | Two registries |
| M01-02 | Integrated | Not verified | No load evidence |
| M01-03 | Integrated | Not verified | Not exercised live |
| M01-04 | Integrated | Implemented | Code meets it; live Red submission not evidenced; SARIF question |
| M02-02 | Verified | Partial | Five checks never become findings |
| M02-03 | Verified | Not verified | No four-class live proof |
| M02-04 | Verified | Partial | No indirect injection, RAG or summarizer |
| M02-05 | Verified | Not verified | No live proof; no GraphQL parsing |
| M06-01 | Verified | Partial | Repeated attacks missed |
| M06-05 | Verified | Implemented | Supported; keep the synthetic-data caveat |
| M07-03 | Verified | Partial | Allowlist does not cover GRC's registry |
| M08-03 | Verified | Not verified | Not proven on real text |
| M09-02 | Verified | Partial | No generator |
| M12-02 | Verified | Partial | No Shared site type |
| M12-04 | Verified | Not verified | Gap masking; unreliable inputs |

Red rows M02-01, M03-01 to M04-04 are marked Verified on the strength of the earlier suite run (2941 passed). This pass did not re-check them; they are listed as Not verified here (M02-01 as Implemented by reading), which is a statement about evidence, not a found defect.

## 5. New findings not in the earlier audit

| Area | Finding | Basis |
|---|---|---|
| M10-04 | A patched retest arriving after execution never lowers risk, and rollback never restores it | code reading |
| M01-05 | Re-ingesting a growing log can open a second incident, and contain again, for the same attack | code reading |
| M07-03 | GRC's firewall is unprotected; HOST targets skip the IP allowlist | code reading |
| M08-02 | Imported requirements keep only the first chunk of each clause | code reading |
| M09-03 | Overlapping/partial mappings never produce a nuance gap | code reading |
| M12-02 | "Shared" recovery site missing | code reading |
| M12-04 | Any incident on an asset marks every finding on it as detected | code reading |
| M08-04 | Registry entry for the Blue detector does not describe the running model | code reading |
| M02-02 / M02-04 | Several required attack classes are flagged only, or absent | code reading |
| GRC portal | Read-only; the CISO demo cannot be done in the UI | code reading |

## 6. Cross-platform integration gaps

| # | Gap | Requirements | Tasks |
|---|---|---|---|
| X-1 | No shared asset identity; 1 of 8 incidents delivered; Red fixture rejected | M01-01, M01-05 | C1 |
| X-2 | Unknown assets bypass approval | M07-02 | B2, C1 |
| X-3 | Simulated actions and simulated retests lower GRC risk and clear drift | M07-01, M07-04, M10-04, M09-03 | C2, B4, B5, G2 |
| X-4 | Rollback and later retests not reflected in risk | M10-04 | G2 |
| X-5 | No reload, resend or findings polling | M01-05, E08-01 | B6 |
| X-6 | Integrated mode reads bundled samples, no live logs | M01-05, M07-04, M12-04 | B7 |
| X-7 | XAI and evidence lost at API-04 | M06-03 | C2, B11 |
| X-8 | No common identity or roles | M01-06, M07-02 | C3, B1, S4 |
| X-9 | Correlation unproven across all paths | M01-03 | S2 |
| X-10 | No frozen OpenAPI file or CI | DEP-01 | S5 |
| X-11 | No automated end-to-end test against the shipped registry | all M01 | V1 |

## 7. SRS obligations without a Feature ID

| Obligation | State | Tasks |
|---|---|---|
| A-01 synthetic data, no PII to external LLMs | Local Ollama by design; no automated check | S6 |
| A-02 isolated lab | Internal Docker networks configured; Blue API also sits on the lab network | B1 |
| A-03 LLM never the authority | Stated and coded in SOAR, risk, optimizer; needs an explicit test | S6 |
| A-04 standalone and integrated modes | Red and Blue have both; GRC portal shows nothing in standalone | G14 |
| DEP-01 frozen schema/OpenAPI and UTC | JSON Schemas yes; no checked-in OpenAPI | S5 |
| DEP-02 tag never an ML feature | Guard and unit test exist | S2, S6 |
| OQ-01..04 design answers | OQ-03 answered (ADR-009); OQ-01, 02, 04 not found as recorded answers | S6 |
| Gate 0 secret scanning, PR template, branch protection | No `.github/` or gitleaks config in the repo; branch protection not checked | S5 |
| Gate 4 live demo: 3+ attacks, unseen regulation, executive workflow | Not rehearsable today | V1, G14 |
| Canvas, reports, diagram, videos, work table | Missing | D1 |

## 8. Questions for the instructor

| # | Question | Affects |
|---|---|---|
| Q1 | Must API-03 accept a stand-alone SARIF file, or is JSON with embedded SARIF enough? | M01-04 |
| Q2 | Is GraphQL required, given "REST/GraphQL traffic or OpenAPI specs"? | M02-05 |
| Q3 | What counts as an "unseen target"? | M03-03 |
| Q4 | What overhead is acceptable for "without degrading host performance", and is a VM acceptable? Are file imports acceptable for "syslog/API" ingestion (assumed no)? | M05-02, M05-01 |
| Q5 | Must scanned PDFs (OCR) be handled? | M08-02 |
| Q6 | Must the system generate mapping rationales, or is enforced human rationale enough? | M09-02 |
| Q7 | Are E01-E08 part of "100% compliance"? Which are graded? | all E |
| Q8 | May ISO/IEC and PCI baselines be team-written structured summaries? Do CRAMM/MEHARI/EBIOS models inspired by the methods suffice? Are dry-run vendor drivers acceptable in a lab without the devices? Which PDPL notification deadlines apply? | M08-01, M10-01, M07-01, M12-03 |

## 9. Requirement by requirement

Items 1-4 are here; change, dependencies and acceptance criteria are in the backlog (by task ID); tests and required evidence are in the verification plan.

### M01

#### M01-01 (P0) Synthetic asset & identity registry: Partial
- **SRS demands:** One coherent synthetic organisation: web apps, APIs, LLM chatbots, AD servers, Linux hosts, firewalls; business owners; tiers 1-4; no real PII. The module objective requires consistent asset identifiers across all three teams.
- **Exists:** GRC seeds 13 assets with owners, tiers and dependencies (`shared/fixtures/grc/assets.json`). Blue has its own 9-asset file (`blue/fixtures/api01_assets.json`).
- **Missing or incorrect:** The two registries share no `asset_id`, use different host names (`dc01.corp.lab` / `dc01`) and different IP ranges (`10.10.x` / `172.22.0.x`). There is no single organisation.
- **Basis:** executed (2026-12-25) · **Tasks:** C1, V3

#### M01-02 (P0) Asset criticality API (API-01): Not verified
- **SRS demands:** `GET /api/v1/assets/profile` returns asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards in under 500 ms.
- **Exists:** Endpoint implemented and role-protected; all fields; measured 13 ms once with 13 assets.
- **Missing or incorrect:** No load or concurrency evidence; Red and Blue consumption not shown together against one registry; behaviour of consumers with a stale or unreachable GRC not proven.
- **Basis:** executed (2026-12-25) · **Tasks:** S3, V2

#### M01-03 (P0) Exercise correlation tagging (API-02): Not verified
- **SRS demands:** Propagate X-Exercise-Run-ID and X-Attack-Stage in HTTP headers or syslog tags across Red traffic and Blue telemetry; never an ML feature.
- **Exists:** Red's scope-guarded transport overwrites both headers; the lab proxy logs them; only `collectors/lab_proxy.py` extracts them; feature extraction rejects correlation keys.
- **Missing or incorrect:** No live proof that every Red request path (crawler, engines, browser probe, replay) is tagged. Non-proxy collectors ignore syslog tags.
- **Basis:** code reading · **Tasks:** S2, S6

#### M01-04 (P0) Verified findings ingestion (API-03): Implemented
- **SRS demands:** `POST /api/v1/findings` accepts standardized JSON and SARIF 2.1.0, validates schema integrity, rejects unverified findings.
- **Exists:** Envelope with embedded SARIF, schema and cross-field validation, verified-only, idempotent 409, audit. A correctly addressed finding is accepted.
- **Missing or incorrect:** A stand-alone SARIF document is not accepted (instructor question Q1). The shared Red fixture finding is rejected (404) because of the registry split.
- **Basis:** executed (2026-12-25) · **Tasks:** C4, S1, S5

#### M01-05 (P0) Incident & containment telemetry (API-04): Partial
- **SRS demands:** `POST /api/v1/incidents` accepts alerts, XAI, MTTD/MTTC/MTTR and containment status into GRC.
- **Exists:** Endpoint with revisions, reference checks and audit.
- **Missing or incorrect:** 1 of 8 Blue incidents delivered. Incidents are not reloaded after restart; queued posts are never resent (`flush_outbox` has no caller); findings are not polled; re-ingesting a growing log can create a new incident ID for old alerts (code reading, not reproduced).
- **Basis:** executed (2026-12-25) · **Tasks:** C1, C2, B5, B6, B7, V1

#### M01-06 (P1) Role-based workspace separation: Partial
- **SRS demands:** Distinct workspaces for Red Operator, SOC Analyst, CISO/Risk Owner, Admin, with audited action logs.
- **Exists:** GRC: real RBAC and audit. Frontend: workspaces per role; `/grc/*` is limited to CISO/admin sessions.
- **Missing or incorrect:** Blue has no roles and, as shipped, no authentication; Red and Blue workspaces are chosen client-side; Blue audit entries carry a self-declared actor; GRC pages are read-only, so CISO work cannot be done in the workspace.
- **Basis:** executed (2026-12-25) · **Tasks:** C3, B1, G14, S4

### M02

#### M02-01 (P0) GRC-driven target prioritization: Implemented
- **SRS demands:** Ingest API-01 profiles and rank targets by criticality tier and regulatory exposure.
- **Exists:** `recon/targets.py`: tier, then number of standards, then MTD; scope check per asset; deterministic.
- **Missing or incorrect:** Assets given as bare IP/hostname are skipped. Live consumption from the unified registry not shown.
- **Basis:** code reading · **Tasks:** R4

#### M02-02 (P1) Web & session exploitation: Partial
- **SRS demands:** Autonomously test and exploit: XSS (body, attribute, inline JS), SQLi (error, boolean, time), SSRF, session fixation/hijacking, SOP/CORS, clickjacking.
- **Exists:** Reflected XSS, time-based SQLi and blind SSRF produce verifiable findings.
- **Missing or incorrect:** Error SQLi, boolean SQLi, CORS, clickjacking and fixation are only `WebWeakness` records: no exploit proof, not exported as findings.
- **Basis:** code reading · **Tasks:** R1

#### M02-03 (P1) Business logic & access control: Not verified
- **SRS demands:** Detect horizontal/vertical IDOR, hidden price/role tampering, multi-step workflow skipping, privilege escalation.
- **Exists:** Object-access and rule-bypass hypotheses with replay verification.
- **Missing or incorrect:** No evidence that all four classes are generated and proven against a live target.
- **Basis:** code reading · **Tasks:** R3

#### M02-04 (P1) LLM & ML endpoint red teaming: Partial
- **SRS demands:** Probe chatbots, RAG pipelines and summarization endpoints for direct AND indirect prompt injection, system-prompt leakage and insecure output handling.
- **Exists:** Canary-based direct injection / prompt-leak probe; insecure output flagged. A lab chatbot exists, uncommitted (`red/lab/chatbot/`).
- **Missing or incorrect:** No indirect injection; no RAG or summarization probe; insecure output is never proven in a sink; no recorded live result in this review.
- **Basis:** code reading · **Tasks:** R2

#### M02-05 (P1) Mobile backend & API analyzer: Not verified
- **SRS demands:** Ingest mobile REST/GraphQL traffic or OpenAPI specs; find BOLA, weak JWT validation, exposed debug endpoints.
- **Exists:** HAR and OpenAPI ingestion; BOLA, JWT and debug engines.
- **Missing or incorrect:** No GraphQL schema or traffic parsing (question Q2). No live proof for the three flaw classes in this review.
- **Basis:** code reading · **Tasks:** R3

### M03

#### M03-01 (P0) Persistent session & memory store: Not verified
- **SRS demands:** Track cookies, JWTs, CSRF tokens, endpoints and past failed payloads across multi-turn loops.
- **Exists:** `orchestrator/memory.py`, `recon/session.py`. Not re-reviewed in this pass.
- **Missing or incorrect:** Independent evidence against the acceptance wording.
- **Basis:** limited inspection · **Tasks:** R4

#### M03-02 (P1) Reflection & parser context inspector: Not verified
- **SRS demands:** Identify sink context (HTML, JS string, SQL, URL) and mutate payloads to bypass basic filters.
- **Exists:** `orchestrator/context_inspector.py`. Not re-reviewed.
- **Missing or incorrect:** Evidence for all four contexts and for filter bypass.
- **Basis:** limited inspection · **Tasks:** R4

#### M03-03 (P1) Multi-step attack chain planner: Not verified
- **SRS demands:** Combine at least two interacting weaknesses into an exploit chain against an UNSEEN target.
- **Exists:** Chain planner and lab campaign scripts; an earlier live-lab SQLi-to-access-control run is recorded in the matrix.
- **Missing or incorrect:** The recorded run used a target the team built; 'unseen' is not demonstrated (question Q3).
- **Basis:** limited inspection · **Tasks:** R3

#### M03-04 (P0) Loop prevention & rate governor: Not verified
- **SRS demands:** Max step budgets, duplicate payload hashing, request throttling.
- **Exists:** `orchestrator/governor.py`. Not re-reviewed.
- **Missing or incorrect:** Independent evidence.
- **Basis:** limited inspection · **Tasks:** R4

### M04

#### M04-01 (P0) Hard-coded target allowlist: Not verified
- **SRS demands:** Transport-level allowlist blocking all external traffic before socket connection.
- **Exists:** `scope/{guard,transport,pinned_backend}.py`. Not re-reviewed.
- **Missing or incorrect:** Independent evidence, including redirects, DNS rebinding and the headless browser.
- **Basis:** limited inspection · **Tasks:** R4

#### M04-02 (P0) Headless browser & OOB verifier: Not verified
- **SRS demands:** Verify XSS by DOM execution, blind SSRF by local OOB listener, blind SQLi by statistical differences.
- **Exists:** `verification/`, `live_runner.py`. Not re-reviewed.
- **Missing or incorrect:** Current live evidence for all three verifiers.
- **Basis:** limited inspection · **Tasks:** R4

#### M04-03 (P0) Anti-hallucination gate: Not verified
- **SRS demands:** Discard LLM-hypothesised vulnerabilities without deterministic proof; 0% unverified exported.
- **Exists:** `verification`, `reporting/export_guard.py`; GRC also rejects unverified. Not re-reviewed.
- **Missing or incorrect:** Independent adversarial evidence.
- **Basis:** limited inspection · **Tasks:** R4

#### M04-04 (P1) Chained JSON & SARIF 2.1.0 exporter: Not verified
- **SRS demands:** Export verified findings with CWE, STRIDE, ATT&CK ID, CVSS vector, reproducible PoC and ordered chain_steps to API-03.
- **Exists:** `reporting/sarif.py`, `finding_builder.py`. Not re-reviewed.
- **Missing or incorrect:** Validation against the official SARIF 2.1.0 schema and acceptance of a live chained finding.
- **Basis:** limited inspection · **Tasks:** R4

### M05

#### M05-01 (P0) Multi-vendor perimeter collector: Partial
- **SRS demands:** Ingest syslog/API telemetry from at least two perimeter sources (FortiGate, Cisco IOS/ASA, Suricata/pfSense).
- **Exists:** FortiGate and Suricata parsers, fed by files in a directory.
- **Missing or incorrect:** No syslog listener or API receiver. (Two vendor formats are parsed; the ingestion channel is what is missing.) No Cisco parser.
- **Basis:** executed (2026-12-25) · **Tasks:** B8

#### M05-02 (P0) Windows & AD artifact collector: Partial
- **SRS demands:** Capture high-signal Security/Sysmon IDs (4624/4625, 4769, 4688, WMI/Registry persistence) without degrading host performance.
- **Exists:** Parser with an ID allow-list, reading exported JSON lines.
- **Missing or incorrect:** No collector/forwarder that captures on a host; no performance measurement.
- **Basis:** code reading · **Tasks:** C4, B10, V2

#### M05-03 (P0) Linux host & auditd collector: Partial
- **SRS demands:** Capture auth.log, syslog and auditd: sudo escalation, cron/systemd persistence, abnormal outbound sockets.
- **Exists:** auth.log and syslog parsing; auditd keys.
- **Missing or incorrect:** Abnormal-socket detection expects `daddr=`/`dport=`, which real auditd does not emit; `SOCKADDR` records are dropped.
- **Basis:** executed (2026-12-25) · **Tasks:** B9

#### M05-04 (P0) Unified ECS/OCSF normalizer: Implemented
- **SRS demands:** Canonical JSON with timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log.
- **Exists:** `normalizer.py` with published JSON schema; deduplicated, sorted.
- **Missing or incorrect:** Nothing against the wording. New sources from M05-01 to 03 must pass the same checks.
- **Basis:** executed (2026-12-25) · **Tasks:** V3

### M06

#### M06-01 (P1) Deterministic correlation rule engine: Partial
- **SRS demands:** Detect known multi-stage signatures across network and host logs (Kerberoasting, password spraying, ARP spoofing).
- **Exists:** Six rules including the three named; spraying stage 2; sudo-then-persistence; ARP with IDS confirmation.
- **Missing or incorrect:** Each rule keeps only the largest burst per key, so a repeated attack is silently missed (two sprays 2 h apart gave 1 hit). Little correlation across sources except ARP.
- **Basis:** executed (2026-12-25) · **Tasks:** B12

#### M06-02 (P1) Behavioural ML anomaly detector: Partial
- **SRS demands:** Models on auth burst rate, DNS entropy (T1071.004) and a lateral movement graph, with a balanced benign/malicious dataset.
- **Exists:** RandomForest and IsolationForest on 17 window features; balanced training (216/216).
- **Missing or incorrect:** No lateral-movement graph or feature. Train and test come from one generator.
- **Basis:** code reading · **Tasks:** B13

#### M06-03 (P0) Mandatory XAI rationale engine: Partial
- **SRS demands:** Every detection AND response recommendation carries contributing features (e.g. SHAP), log evidence and reasoning.
- **Exists:** SHAP for ML windows; rule reasons; evidence lines inside Blue.
- **Missing or incorrect:** Rule alerts without an ML window send GRC a placeholder (`value 1.0, shap 0.0`). API-04 carries only the primary alert and no log evidence. Response recommendations (next steps) carry no explanation.
- **Basis:** executed (2026-12-25) · **Tasks:** C2, B11

#### M06-04 (P1) LLM/RAG alert triage & MITRE: Partial
- **SRS demands:** Contextualize CORRELATED alerts with a MITRE ATT&CK + GRC asset-criticality RAG pipeline into concise analyst briefs.
- **Exists:** TF-IDF retrieval over 15 techniques, local Ollama with template fallback; live chat recorded earlier.
- **Missing or incorrect:** Briefs are per alert, not per correlated incident; asset context is absent when the asset is unmatched.
- **Basis:** executed (2026-12-25) · **Tasks:** B14

#### M06-05 (P0) Confusion matrix & sensitivity suite: Implemented
- **SRS demands:** Evaluate against a labelled mixed-OS test set: TP, TN, FP, FN, precision, recall, F1, accuracy, threshold trade-off.
- **Exists:** Reproduced on 2026-12-25 in memory, two identical runs matching the committed report: hybrid TP 90, TN 1947, FP 11, FN 0 on 2048 windows; sweep and per-attack figures identical.
- **Missing or incorrect:** Nothing against the wording. Caveats: self-generated data; reproduced on the host venv (scikit-learn 1.10.0), not in the container. Must be re-run after M06-01/02 changes.
- **Basis:** executed (2026-12-25) · **Tasks:** B13, V3

### M07

#### M07-01 (P1) Vendor-neutral action abstraction: Partial
- **SRS demands:** Decouple Block IP / Isolate Host / Disable User from vendor drivers (FortiGate REST, Cisco CLI/API, iptables/Windows Firewall, AD disable).
- **Exists:** Intent/driver split; lab proxy enforces; FortiGate, iptables and AD build commands only.
- **Missing or incorrect:** No Cisco or Windows Firewall driver; no live sender/executor for the others; all-simulated results are reported as `executed`.
- **Basis:** executed (2026-12-25) · **Tasks:** C2, B5, B15

#### M07-02 (P0) Tiered autonomy & HITL gate: Partial · **SAFETY FAILURE**
- **SRS demands:** Auto-execute low-impact containment on tier 3/4 when confidence >= threshold; pause, show XAI and require human approval before isolating tier 1/2.
- **Exists:** Gate logic is correct when the asset is known.
- **Missing or incorrect:** SAFETY FAILURE: unknown assets default to tier 4, so `isolate_host` and `disable_user` ran automatically for attacks logged on the domain controller; approval needs no credential and is reachable from the lab network.
- **Basis:** executed (2026-12-25) · **Tasks:** C3, B1, B2

#### M07-03 (P0) Self-DoS & allowlist guardrails: Partial
- **SRS demands:** Protected allowlists (domain controllers, gateway IPs, SIEM/GRC servers) so playbooks never sever critical services.
- **Exists:** Static list of IPs, host names and users; refusal is unconditional.
- **Missing or incorrect:** The list describes Blue's private network: GRC's firewall `fw01` (10.10.0.1) is protected by neither name nor IP. HOST intents are checked by name only, so a protected IP behind an unlisted name is not refused (found by reading; not reproduced).
- **Basis:** code reading · **Tasks:** C1, B3

#### M07-04 (P1) Virtual patch validation & KPI export: Partial
- **SRS demands:** Re-test Red PoCs against DEPLOYED firewall/WAF rules to verify mitigation, and export mttd/mttc/mttr to GRC.
- **Exists:** KPI fields exported. A `RedLibraryReplayer` class exists.
- **Missing or incorrect:** The verification half is not implemented: the running service always uses a simulator that sends no packet and reported `patched` with no target present. MTTD comes from log time, not detection time. Proxy rules match the URI, not request bodies.
- **Basis:** executed (2026-12-25) · **Tasks:** C2, B4, B7

### M08

#### M08-01 (P0) Pre-loaded core regulatory knowledge base: Not implemented
- **SRS demands:** Index structured control baselines for ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800-53/30 and Egypt PDPL.
- **Exists:** Catalogue of framework names; upload and indexing for admin-supplied PDFs.
- **Missing or incorrect:** No baseline ships. A fresh install reports all seven `unavailable`. An already populated installation can have documents, but that is operator data, not pre-loading; the running instance was not checked.
- **Basis:** executed (2026-12-25) · **Tasks:** C4, G1

#### M08-02 (P1) Unseen regulation PDF ingestion: Partial
- **SRS demands:** Upload any unseen PDF, parse clauses into STRUCTURED OBLIGATIONS with page/article citations, index immediately.
- **Exists:** Validated upload, clause split, page citations, indexing; manual import turns numbered clauses into requirements.
- **Missing or incorrect:** Obligations are not structured (no actor, duty, type). Import copies only the first chunk of a clause, so long clauses are truncated and a table-of-contents line can shadow the real clause. No OCR.
- **Basis:** code reading · **Tasks:** G3, G14

#### M08-03 (P1) Multi-tier policy hierarchy generator: Not verified
- **SRS demands:** Traceable documentation: Executive Policy -> Control Standard -> SOP.
- **Exists:** Three linked levels with citations, versions and CISO approval; live `ai_draft` recorded earlier.
- **Missing or incorrect:** Not shown on real framework text. With the model off it produces empty headings that look like documents. All three levels share one reference list, so requirement-to-step traceability is coarse.
- **Basis:** code reading · **Tasks:** G4

#### M08-04 (P1) AI model governance registry: Partial
- **SRS demands:** Inventory of Red and Blue models tracking data minimization, autonomous privilege limits, prompt-injection controls, PDPL/GDPR compliance.
- **Exists:** Registry with review workflow; Red, Blue and GRC entries.
- **Missing or incorrect:** No fields for privilege limits, data-minimisation assessment or PDPL/GDPR status; evaluations and requirements empty; the Blue detector entry says Isolation Forest 'to be confirmed' while the service runs RandomForest `blue-rf-1.0` plus Isolation Forest.
- **Basis:** executed (2026-12-25) · **Tasks:** G5

### M09

#### M09-01 (P1) Many-to-many control mapper: Implemented
- **SRS demands:** Classify cross-framework relationships as Equivalent, Overlapping, Partially Overlapping or Framework-Specific (1:N and N:1).
- **Exists:** All four classes, set by a person, second-person review.
- **Missing or incorrect:** Nothing against the wording; empty until M08-01 and no UI to create mappings.
- **Basis:** executed (2026-12-25) · **Tasks:** G14

#### M09-02 (P0) Explainable mapping rationale generator: Partial
- **SRS demands:** GENERATOR: substantive legal/technical rationale and clause evidence for every proposed mapping, never only cosine or keyword similarity.
- **Exists:** A person writes the rationale (>= 40 characters) with evidence and a second reviewer; similarity only suggests candidates.
- **Missing or incorrect:** Nothing generates a rationale. A length check cannot tell whether text is substantive (question Q6).
- **Basis:** code reading · **Tasks:** C4, G6

#### M09-03 (P1) Compliance gap & drift analyzer: Partial
- **SRS demands:** Show where a control satisfies framework A but misses nuances of framework B, and flag drift when Red exploits succeed.
- **Exists:** Per-framework status counts; reuse hints for Equivalent mappings; blocks 'implemented' when an open finding is attached as evidence.
- **Missing or incorrect:** Overlapping/partial mappings produce no nuance gap. A new exploit flags nothing on a control already marked implemented. A simulated retest clears a finding.
- **Basis:** code reading · **Tasks:** G7

#### M09-04 (P1) End-to-end traceability graph: Partial
- **SRS demands:** Clause -> Control -> Policy/SOP -> live Red/Blue evidence -> Risk item.
- **Exists:** Graph builder with access filtering.
- **Missing or incorrect:** Red/Blue evidence appears only when a person attached it; not shown in the UI.
- **Basis:** code reading · **Tasks:** G8

### M10

#### M10-01 (P1) Selectable ISRM methodology engine: Partial
- **SRS demands:** Pluggable formulas for OCTAVE-Allegro, CRAMM, MEHARI, EBIOS and ISO 27005 / NIST 800-30, with transparent parameter weights.
- **Exists:** ISO 27005-, NIST 800-30- and OCTAVE-Allegro-inspired formulas; selection by environment variable; compare endpoint.
- **Missing or incorrect:** CRAMM, MEHARI, EBIOS absent. Weights are hard-coded and only OCTAVE exposes any. The UI selector does nothing.
- **Basis:** executed (2026-12-25) · **Tasks:** G9

#### M10-02 (P1) AI-assisted dependency, SPOF & STRIDE modeler: Partial
- **SRS demands:** Analyze asset architecture graphs to flag SPOFs and classify threats with STRIDE, AI-assisted.
- **Exists:** Deterministic SPOF and articulation points; STRIDE copied from Red findings.
- **Missing or incorrect:** No AI assistance; threats exist only where Red already found something.
- **Basis:** code reading · **Tasks:** G10

#### M10-03 (P0) Live inherent risk elevation: Implemented
- **SRS demands:** Verified findings automatically raise likelihood/exploitability and recalculate inherent risk.
- **Exists:** Risk item and event created in the same transaction; idempotent.
- **Missing or incorrect:** Nothing against the wording.
- **Basis:** executed (2026-12-25) · **Tasks:** V1, V3

#### M10-04 (P0) Live residual risk recalculation: Partial
- **SRS demands:** Ingest containment/patching outcomes, recalculate residual risk and DISPLAY before/after posture deltas.
- **Exists:** Reduction on first `executed` revision; history available by API.
- **Missing or incorrect:** A later patched retest is ignored (`residual_applied` already set) and a rollback never restores risk (code reading). Simulated actions and simulated retests lower risk. No before/after display.
- **Basis:** executed (2026-12-25) · **Tasks:** C2, B5, G2, V1

### M11

#### M11-01 (P1) Four-strategy treatment workbench: Implemented
- **SRS demands:** Mitigate, Transfer, Avoid and Accept workflows for every risk register entry.
- **Exists:** Four strategies by API with validation.
- **Missing or incorrect:** Nothing against the wording; no UI (tracked under M01-06).
- **Basis:** executed (2026-12-25) · **Tasks:** G14, V3

#### M11-02 (P1) Budget-constrained optimizer: Implemented
- **SRS demands:** Deterministic optimisation (knapsack/ILP) selecting the best risk-reduction portfolio within a budget.
- **Exists:** PuLP 0/1 programme with dependencies and mandatory items; tests compare with brute force.
- **Missing or incorrect:** Nothing against the wording.
- **Basis:** executed (2026-12-25) · **Tasks:** V3

#### M11-03 (P0) Mandatory CISO sign-off: Implemented
- **SRS demands:** Risk acceptance and policy exceptions locked in PENDING_CISO_APPROVAL until an authorized CISO/Risk Owner records a signed rationale.
- **Exists:** Pending state, password step-up, no self-approval, subject hash, HMAC signature.
- **Missing or incorrect:** Nothing against the wording. Note: signing key defaults to a derivation of the admin service token.
- **Basis:** executed (2026-12-25) · **Tasks:** V3

### M12

#### M12-01 (P0) BIA timeline & data-loss validator: Implemented
- **SRS demands:** Hard invariant RTO + WRT <= MTD; RPO tracked independently; reject invalid input.
- **Exists:** Enforced on create and edit.
- **Missing or incorrect:** Nothing against the wording.
- **Basis:** executed (2026-12-25) · **Tasks:** V3

#### M12-02 (P1) Off-site resumption recommender & SLA auditor: Partial
- **SRS demands:** Recommend Cold, Warm, Hot, Mirrored or SHARED sites from MTD and budget; scan uploaded vendor SLAs for vague or unenforceable clauses.
- **Exists:** Rule-based choice among cold, warm, hot, mirrored; keyword SLA scan.
- **Missing or incorrect:** No Shared site option. SLA scan is a keyword list; its recall was not measured.
- **Basis:** code reading · **Tasks:** G11

#### M12-03 (P1) CSIRT escalation & breach clock: Partial
- **SRS demands:** CSIRT role matrices and live countdowns for GDPR 72 h and Egypt PDPL obligations.
- **Exists:** CSIRT members, escalation, GDPR rule, countdown computed by API.
- **Missing or incorrect:** PDPL has no deadline until an admin configures one; live countdown in the UI is not shown.
- **Basis:** code reading · **Tasks:** G12, G14

#### M12-04 (P1) Automated after-action review generator: Not verified
- **SRS demands:** From Blue timelines compute MTTD/MTTC/MTTR compliance against SLAs; draft structured AAR and policy update recommendations.
- **Exists:** Deterministic draft generated on exercise end; SLA comparison; rule-based recommendations; CISO sign-off.
- **Missing or incorrect:** Numbers rest on unreliable Blue timestamps and simulated actions. A finding counts as detected if ANY incident exists on its asset, which hides detection gaps. SLA targets are unconfirmed placeholders.
- **Basis:** executed (2026-12-25) · **Tasks:** B7, G13, V1

### E01

#### E01-01 (P2) Adaptive WAF & rate-limit evasion: Not implemented
- **SRS demands:** Detect 403/429 or throttling and adapt timing, encoding or route.
- **Exists:** Throttling governor only.
- **Missing or incorrect:** Detection and adaptation.
- **Basis:** limited inspection · **Tasks:** X1

### E02

#### E02-01 (P2) ML concept drift detection & safe fallback: Partial
- **SRS demands:** Unseen variant -> flag low confidence and escalate, never false containment.
- **Exists:** IsolationForest novelty, uncertainty band, gate escalation.
- **Missing or incorrect:** No drift monitoring or evidence on unseen variants; a rule hit bypasses the low-confidence path by design.
- **Basis:** code reading · **Tasks:** B13, X2

### E03

#### E03-01 (P2) Conflicting regulatory obligations detector: Not implemented
- **SRS demands:** Surface genuine legal conflicts (retention vs erasure) with both citations for human review.
- **Exists:** None found.
- **Missing or incorrect:** Whole feature.
- **Basis:** limited inspection · **Tasks:** X3

### E04

#### E04-01 (P2) Unified RBAC & SSO with append-only audit: Partial
- **SRS demands:** Central role enforcement across all portals with tamper-evident append-only audit.
- **Exists:** GRC RBAC and audit.
- **Missing or incorrect:** SSO, Red/Blue enforcement, tamper evidence.
- **Basis:** limited inspection · **Tasks:** X4

### E05

#### E05-01 (P2) FinOps, metering & entitlements: Partial
- **SRS demands:** Track tokens, cost, latency per run and module; enforce budgets; Admin dashboard.
- **Exists:** Per-call usage logs in three services; LLM page.
- **Missing or incorrect:** Aggregation, cost, enforced budgets.
- **Basis:** limited inspection · **Tasks:** X5

### E06

#### E06-01 (P3) AI quality gates & provider fallback: Partial
- **SRS demands:** Release thresholds (citation validity, PoC precision, XAI completeness) and fallback/queuing on provider timeout.
- **Exists:** Deterministic/template fallbacks.
- **Missing or incorrect:** Quality thresholds, gate and queuing.
- **Basis:** limited inspection · **Tasks:** X6

### E07

#### E07-01 (P3) Unified traceability timeline UI: Not implemented
- **SRS demands:** One trace view Asset -> Exercise -> Chain -> Alert -> Action -> Risk -> AAR.
- **Exists:** None found.
- **Missing or incorrect:** Whole feature.
- **Basis:** limited inspection · **Tasks:** X7

### E08

#### E08-01 (P3) Chaos resilience & closed-loop evasion: Partial
- **SRS demands:** Duplicates, out-of-order, malformed (422), peer outages, plus a live Red-evasion vs Blue-adaptation round.
- **Exists:** Idempotent IDs, revision rules, 422 validation, outbox queue.
- **Missing or incorrect:** Queue never flushed; no evasion round; no chaos suite.
- **Basis:** limited inspection · **Tasks:** B6, V2, X8
