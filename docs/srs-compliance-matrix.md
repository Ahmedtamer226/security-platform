# SRS Compliance Matrix — Integrated Red–Blue–GRC Platform

**Source of truth:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (Baseline v2.0, Dr. Muhammad Hataba, Fall 2026).
**Audit date:** 2026-12-25. **Last verification pass:** 2026-12-25. **Method:** each Feature ID mapped to implementing code + tests in the repo, with test suites executed and live model inference observed where noted.

> **Update (2026-12-25, after the fix pass):** the defects found by the strict audit (`docs/blue-grc-srs-audit.md`) and by the later change review were fixed and the suites rerun.
> **Update (2026-12-26, capstone close-out):** M07-04 is now **Verified** — real PoC replay run live against an authorized disposable lab (`docs/m07-04-live-replay-evidence.md`). M02-02's boolean-blind SQLi and session fixation now export as verifiable findings per ADR-005 §5/§6 (`boolean_diff`, `session_fixation`). **M05-02 remains Partial** (needs a real Windows VM; procedure in `docs/m05-02-windows-vm-test-procedure.md`) — the only non-Verified mandatory row.
>
> **Update (2026-12-25, isolated full-stack verification):** full isolated deployment (Red+Blue+GRC+frontend, GRC-first, fresh and populated-volume migration paths both exercised) found and fixed an unbounded-retry / no-dead-letter defect in Blue's GRC delivery outbox (`blue/src/blue_team/integration/grc_client.py`) and two smaller integration defects (a Blue build break, a dry-run bypass for virtual patches). Blue pytest now 156 passed (was 135); GRC 240; Red 2962/1 skipped; frontend 124; e2e 18/18. M08-02 moved Implemented → Verified on live evidence. Full detail, exact ports/config, and the per-module Red/Blue/GRC audit: `docs/isolated-stack-verification-2026-12-25.md`.

### Verification evidence executed this pass
- **Red:** 2962 passed, 1 skipped (`red/.venv` pytest).
- **Blue:** 135 passed (`blue/.venv` pytest).
- **GRC:** 240 passed (throwaway offline container; SQLite + FastAPI TestClient), including migration 0004 on a populated 0003 database.
- **Frontend:** typecheck clean, 124 tests passed.
- **Blue–GRC end to end:** 18/18 in throwaway containers.
- **Browser check (throwaway GRC):** workspace separation, methodology selection, PDPL deadline rule.
- **Not rerun in this pass:** live Ollama paths (earlier evidence: `docs/llm-application-verification-report.md`); the three services were not rebuilt or restarted as one integrated stack.

### Re-run (2026-12-26, capstone acceptance pass)
- **Red:** 2981 passed, 1 skipped (adds ADR-005 §5/§6 probes/tests).
- **Blue:** 159 passed.
- **Frontend:** typecheck clean, 124 tests passed, production build OK.
- **Blue–GRC end to end:** 18/18 re-run in fresh throwaway containers (API-01 p95 10 ms, API-03 ingest 201, API-04 9/9 stored, approval RBAC, restart/recovery, idempotency).
- **M07-04 live replay:** re-run against a disposable lab — vulnerable/patched/scope-refused all correct (`docs/m07-04-live-replay-evidence.md`).
- **GUI (read-only, running stack):** dashboard, Red Findings & SARIF, Blue Incidents & SOAR load live backend data with honest empty states (real zeros, not fabricated); role-workspace selector present; 3/3 `/health` online. Fixed: the dashboard Risk-Posture card was a static placeholder — now wired to the live `grc.posture` port (M10-03/M10-04), typecheck + tests + build green.
- **Still needed for Integrated/Implemented → Verified:** a *seeded, authenticated, disposable* full stack driven through the browser to demonstrate each populated workflow + persistence (the running stack is empty and must not be written to). M05-02 still needs a real Windows VM. No status was promoted on code/empty-state evidence alone.

### Populated-stack GUI acceptance & persistence campaign (2026-12-26)
Stood up the seeded disposable stack the previous bullet called for — Compose project `secplat-iso`
on shifted loopback ports (frontend 18090 / grc 18001 / red 18002 / blue 18003), own networks and
volumes, integrated mode, LLM disabled (deterministic). **The running `secplat-*` stack was not
touched** (confirmed intact; disposable stack torn down with `down -v`). Seeded real role accounts
(ciso1/analyst1/redop1 + admin), 15 assets, 7 frameworks, an active exercise; Blue's pipeline
genuinely produced 8 incidents. Drove populated workflows through the browser against real backend
APIs + real DB persistence (no mocks): CISO incident **approval** (drivers dry-run, API-04 to GRC,
full audit chain of custody) and **rejection**; API-03 **finding ingestion** → live inherent-risk
elevation in the posture GUI; CISO **risk write** (persisted in DB); regulatory library rendered.
Verified RBAC on **both** frontend (tested guard) and backend (live 403/200 across all four roles,
GRC + Blue). Confirmed **persistence across a service restart** (identical snapshot after
`docker restart` of grc+blue). Promoted on this live+GUI evidence: **M01-01, M01-04, M01-06,
M07-01, M08-01, M10-03 → Verified**. Kept honest: M10-04 Integrated (residual recalc is live but a
reduction needs a non-simulated containment / live lab target), M10-02 Implemented (AI-assist uses
the disabled LLM), M08-04 Implemented (not exercised), M05-02 Partial (Windows VM). One cosmetic
nit logged (a SOAR planned-action label host vs the correctly-targeted attacker IP) — since
investigated and found **not a defect** (the label shows the asset's hostname while the driver
resolves it back to the same asset's IP; regression test `blue/tests/unit/test_soar.py::test_isolate_host_label_shows_hostname_but_rule_targets_the_same_assets_ip`). Full detail +
genuine screenshots: `docs/populated-stack-acceptance-2026-12-26.md`,
`docs/evidence/populated-stack-2026-12-26/`.

### Enforcing-containment + deep-GUI pass (2026-12-26, second seeded run)
Brought the disposable `secplat-iso` stack back up with the lab_proxy driver **enforcing** (not
dry-run) to validate M10-04 with a *real* containment, and exercised the remaining Integrated/
Implemented GUI rows. Results (all on genuine, live data; `secplat-*` never touched; stack torn
down afterward):
- **M10-04 → Verified.** CISO-approved `isolate_host` on dc01 ran lab_proxy to status `executed`;
  it wrote a real enforcement rule (`blue-264cc182bc8c`, isolate 172.22.0.71) that the nginx
  lab-proxy **applied** (`event: applied, revision 1, rules 1`); GRC recomputed dc01 inherent 20 →
  **residual 10 (Δ −10)**, shown live on the Posture page. *No simulated containment used as proof.*
  (Fresh named volume needed a one-time `chown` to the Blue uid + a readable rule file for the
  proxy — a disposable-stack volume-init detail, recorded in `docs/populated-stack-acceptance-2026-12-26.md`, not a product defect.)
- **M01-02 → Verified.** API-01 p95 = 52 ms over 50 live calls (< 500 ms budget).
- **M06-02 / M06-03 → Verified.** Alert Triage renders all 8 real alerts with rule evidence, SHAP
  (blue-rf-1.2 score 0.956 from base 0.501) and 23 raw-evidence rows — no placeholders.
- **M08-04 → Verified.** AI Model Governance page (administrator) lists every Red/Blue model with
  autonomy limits, data-minimisation, fail-safe and live ISO 42001 / PDPL-GDPR assessment.
- **M09-04 → Verified.** `/compliance/traceability` = 642 nodes / 329 edges / 5-hop chain; Gaps &
  Traceability page shows the posted finding auto-linked to the dc01 Blue incidents.
- **Kept honest (still Implemented/Partial — genuine external blockers):** M05-01 & M05-03 (need a
  real appliance / lab host capture, not synthetic records), M05-02 (real Windows VM), M06-04 &
  M09-02 (live LLM, disabled here), M09-03 (gap/drift flagging needs control mappings, 0 seeded),
  M10-02 (AI-suggest uses the disabled LLM; deterministic STRIDE/SPOF works).
- **Mandatory totals after the two seeded-stack campaigns (pre-closure-audit): 44 Verified / 6 Implemented / 0 Integrated / 1 Partial (51).** Superseded by the closure audit below → 48/2/0/1.

### Final SRS closure audit (2026-12-26)
Audited the 7 remaining non-Verified rows against their **exact SRS acceptance criteria** (p.7, 8, 11)
and completed every one feasible in this environment, with evidence appropriate to the criterion
(not code/unit-tests/simulation). A disposable standalone GRC (`secplat-iso/grc:test`, ephemeral DB)
was wired to a **throwaway Ollama that read secplat's model volume read-only** (no writes to secplat;
`secplat-*` never touched; all torn down afterward). Results:
- **M06-04 → Verified.** Criterion = MITRE + asset-criticality RAG analyst briefs. Live Ollama: 10/10
  alerts briefed by `ollama:qwen2.5:3b` (0 fallbacks), grounded in MITRE + asset tier/MTD/standards.
- **M09-02 → Verified.** Criterion = substantive rationale + clause evidence, not cosine/keyword. Live
  `draft-rationale` ISO-27001 A.8.24 ↔ NIST SC-13 returned a rationale + two verbatim clause quotes
  (checked present); an unrelated pair was correctly rejected. `M09-02-live-rationale.json`.
- **M09-03 → Verified.** Criterion = (a) nuance gap A-satisfies/B-misses + (b) drift on Red exploit.
  Live: approved overlapping ISO A.5.15 ↔ NIST AC-3 → nuance gap on AC-3; a verified CWE-639 finding
  on db01 → drift on ISO A.5.15. `M09-03-gap-and-drift.json`.
- **M10-02 → Verified.** Criterion = flag SPOFs + classify threats via STRIDE from the asset graph
  (deterministic `build`, not the AI-suggest). Live `GET /threat-model`: 5 SPOFs (core-sw01 +4) with
  STRIDE threats per asset. `M10-02-spof-stride.json`.
- **M05-01, M05-03 (Implemented), M05-02 (Partial) — genuine external blockers, probed not assumed.**
  M05-03: a privileged container confirmed the WSL2 kernel exposes **no audit subsystem**
  (`M05-03-auditd-env-probe.txt`), so real auditd capture needs a real Linux VM/host. M05-01 needs a
  real perimeter appliance/sensor. M05-02 needs a real Windows VM. Ready-to-run packages:
  `docs/m05-02-vm-package/`, `docs/m05-telemetry-vm-package/`.
- **Totals after the closure audit: 48 Verified / 2 Implemented / 0 Integrated / 1 Partial (51).**
  The 3 remaining rows are all M05 (telemetry capture from a real sensor/host/VM) — one coherent
  external-dependency class, no missing implementation. Evidence: `docs/evidence/closure-2026-12-26/`,
  closure report `docs/capstone/closure-report-remaining-7.md`.

### Status vocabulary (evidence-based; a status is never claimed above its evidence)
- **Verified** — code present **and** its automated tests were executed-passing in this pass, and/or live inference / a live lab run observed the behaviour. Where a suite exercised an **offline double** (e.g. GRC RAG with hashing / `DisabledLLM` backends) and the live model path was confirmed only at the **raw Ollama endpoint**, the row says so; where the app's own code path has since been exercised (Phase 2) the row cites `docs/llm-application-verification-report.md`.
- **Integrated** — wired across subsystems through the API gateway, with cross-service **contract/loop tests executed-passing**.
- **Implemented** — implementing code is present and maps to the feature, but **no executed test or live evidence in this pass confirms its acceptance criteria**.
- **Partial** (written "Partially implemented" in rows the correction did not relabel) — some acceptance criteria are addressed; others are missing or thin. Where the audit's verdict is "Not met" but part of the mechanism exists, the row is Partial and says so.
- **Not implemented** — no implementing code found.
- **Not verified** — code is present but **no test or live evidence confirms the stated acceptance criterion**.

Evidence paths are repo-relative.

---

## Section 2 — Mandatory Scope (M01–M12)

### M01 — Shared Context, Identity & Cross-Course API Gateway (All • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M01-01 | Synthetic Asset & Identity Registry | P0 | Verified | `shared/fixtures/grc/assets.json` (15 assets); `blue/tests/unit/test_shared_registry.py`; `tests/e2e/run_blue_grc.sh` 18/18; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | One registry for Blue and GRC, lab hosts included, within the 10-15 asset range (size is tested). Promoted 2026-12-26: 15 assets seeded, served by API-01, rendered live in the GUI (posture/risk register) and persisted across a service restart. |
| M01-02 | Asset Criticality API (API-01) | P0 | Verified | `grc/app/api/assets.py`; contract tests `grc/tests/test_contract_*.py`, `red/tests/contract/` | API-01 **p95 = 52 ms (max 93 ms) over 50 live calls against the seeded disposable GRC (2026-12-26)**, well under the 500 ms budget; earlier throwaway-container test `tests/e2e/blue_grc_e2e.py` agreed. |
| M01-03 | Exercise Correlation Tagging (API-02) | P0 | Verified | `red/src/red_team/scope/correlation.py`; `blue/tests/unit/test_collectors.py::test_lab_proxy_extracts_api02_into_correlation_only` | Exercise ids are tagged and stripped before ML: `detection/features.py::assert_no_correlation_fields` runs on every event; `test_detection.py` DEP-02. |
| M01-04 | Verified Findings Ingestion (API-03) | P0 | Verified | `grc/app/modules/gateway/`; `tests/e2e/run_blue_grc.sh` 18/18; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | Promoted 2026-12-26: a verified Red finding ingested live (201), auto-generated a GRC risk, and rendered in the GUI (posture open-findings, risk register); persisted. Stand-alone SARIF is still an open instructor question. |
| M01-05 | Incident & Containment Telemetry (API-04) | P0 | Verified | `blue/src/blue_team/{persistence,service}.py`; `blue/tests/unit/test_durability.py`; `tests/e2e/run_blue_grc.sh` 18/18 | 9/9 incidents stored; queued revision resent after restart; re-ingest opens no duplicate; findings polled. Isolated containers, synthetic logs. |
| M01-06 | Role-Based Workspace Separation | P1 | Verified | `frontend/src/app/auth/WorkspaceGuard.tsx`, `nav.ts`; `blue/src/blue_team/auth.py`; `red/src/red_team/service/run_api.py`; `nav.test.ts`, `test_run_api.py`, `test_approval_safety.py`; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | Promoted 2026-12-26: enforced live on **both** layers — frontend guard (tested; soc_analyst blocked from GRC Hub, ciso sees only Blue+GRC in the browser) and backend (live 403/200 across all four roles for GRC posture/risks/users:manage and Blue approve/read; admin is reader-only on Blue approval by separation of duties). Red read routes are still protected by the shared service token only, and standalone mode has no identities. |

### M02 — Autonomous Recon & Multi-Domain Offensive Engine (418 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M02-01 | GRC-Driven Target Prioritization | P0 | Verified | `red/src/red_team/recon/targets.py`, `orchestrator/planner.py`; Red suite; advisory-planner live app-path verified (`source=llm`, `docs/llm-application-verification-report.md` §1) | ranks by criticality |
| M02-02 | Web & Session Exploitation | P1 | Verified | `orchestrator/web_session.py`; `verification/{timing_probe,session_probe}.py`; `tests/unit/test_orchestrator_web_session.py` | XSS, error/boolean/time SQLi, CORS, clickjacking, session fixation — all exported as verifiable findings; boolean (`boolean_diff`) and fixation (`session_fixation`/`session_check`) per ADR-005 §5/§6 |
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
| M05-01 | Multi-Vendor Perimeter Collector | P0 | Implemented | `blue/src/blue_team/collectors/{receiver,fortigate,suricata}.py`; `blue/tests/unit/test_receiver.py`; normalizer dispatch `fortigate.log`+`suricata_eve.json` | Two vendor sources (FortiGate + Suricata) over syslog UDP/TCP (sender allow-list) + authenticated HTTP; the end-to-end normalize pipeline handles both. **External blocker (closure audit 2026-12-26):** the SRS asks to *ingest from* real perimeter sources; this environment has no real FortiGate/Suricata/pfSense appliance emitting live telemetry, so a Verified promotion would rest on self-generated (simulated) logs, which the audit rules out. Dependency: capture from a real appliance or a live Suricata sensor on real traffic. Two sources satisfy the "at least two" wording; no Cisco parser. |
| M05-02 | Windows & AD Artifact Collector | P0 | Partial | `blue/forwarder/Send-BlueEvents.ps1`; `blue/src/blue_team/collectors/windows.py`; `test_windows_forwarder.py` | A forwarder now captures the listed Security/Sysmon IDs and posts them to Blue. Conversion is tested with a synthetic event; it was not run against a real event log. Blocked: end-to-end run and the host-performance measurement need a lab Windows VM and an agreed overhead budget. |
| M05-03 | Linux Host & Auditd Collector | P0 | Implemented | `blue/src/blue_team/collectors/linux.py`; `test_collectors.py::test_real_auditd_multi_record_events`; **env probe** `docs/evidence/closure-2026-12-26/M05-03-auditd-env-probe.txt` | auth.log (sshd/sudo), syslog (cron/arpwatch) and auditd (SOCKADDR decoded v4/v6, records grouped by serial) parsers complete and unit-tested on real record format. **External blocker (closure audit 2026-12-26, probed not assumed):** a privileged Debian container showed the Docker Desktop/WSL2 kernel exposes **no Linux audit subsystem** (`auditctl -s` → "Operation not permitted"; no audit sysctl), so real auditd events cannot be produced here. Dependency: a real Linux VM/host with CONFIG_AUDIT + auditd (same class as M05-02). |
| M05-04 | Unified Schema Normalizer (ECS/OCSF) | P0 | Verified | `blue/src/blue_team/normalizer.py`, `blue/contracts/normalized_event.schema.json`; `test_collectors.py::test_directory_normalization_is_sorted_deduplicated_and_complete`, `tests/contract/test_contracts.py` | canonical event; schema-validated |

### M06 — Hybrid Detection, XAI & Confusion Matrix (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M06-01 | Deterministic Correlation Rule Engine | P1 | Verified | `blue/src/blue_team/detection/rules.py`; `test_detection.py::test_every_burst_is_evaluated_not_only_the_largest` | Every non-overlapping burst per source is evaluated. |
| M06-02 | Behavioral ML Anomaly Detector | P1 | Verified | `detection/{features,dataset,ml}.py`; `samples.py` (A7, B1); `test_detection.py`; `reports/confusion_matrix.md`; **seeded-stack GUI** `docs/evidence/populated-stack-2026-12-26/13-M06-02-03-shap-rationale.jpg` | Model blue-rf-1.2, threshold 0.45 chosen on a separate validation set. Test set (seed 42) hybrid: TP 100, FP 21, FN 0, precision 0.83, recall 1.00 (before tuning FP 22; before the lateral-movement features FP 11 with 10 missed). Fresh holdout seed: FP 19 (was 17), so the shipped model is not better on every seed; the 10-seed mean false-positive rate improved. All data is synthetic. **Live in the seeded-stack GUI pass (2026-12-26): Alert Triage renders the ML verdict with SHAP on blue-rf-1.2 (score 0.956 from base 0.501; `auth_fail_count=22` +0.308, `auth_distinct_users=22` +0.276) over real detections — 4 rule+ML and 4 ML-only alerts.** |
| M06-03 | Mandatory XAI Rationale Engine | P0 | Verified | `blue/src/blue_team/{detection/engine.py,service.py,integration/incident.py}`; `test_service_and_integration.py::test_every_incident_explains_itself_to_grc`; `tests/e2e/run_blue_grc.sh`; **seeded-stack GUI** `docs/evidence/populated-stack-2026-12-26/13-M06-02-03-shap-rationale.jpg` | No placeholder values: rule-only alerts attribute the confidence to the rule. Every alert's rationale, log lines and the reason for the recommended action are stored by GRC. **Live in the seeded-stack GUI pass (2026-12-26): every one of the 8 real alerts opens a "Why it fired" rationale with the rule conditions (e.g. R-AUTH-001: 22 distinct accounts, spray-not-brute-force, stage-2 logon), SHAP contributions and 23 raw evidence rows — no placeholders.** |
| M06-04 | LLM/RAG Alert Triage & MITRE | P1 | Verified | `triage/rag.py` (TF-IDF MITRE-KB retriever + exact-ID match + asset API-01 context); `service.py`; IncidentDrawer; `docs/llm-application-verification-report.md` | SRS criterion: contextualise correlated alerts using a MITRE ATT&CK + GRC asset-criticality RAG pipeline to generate concise analyst briefs. **Verified on the live application path with real Ollama (closure audit 2026-12-26 / Phase-2 LLM report): 10 of 10 alerts carry a brief with `triage_engine == ollama:qwen2.5:3b-instruct-q4_K_M` (0 template fallbacks), each grounded in the alert's MITRE techniques + the asset's tier/MTD/standards, e.g. "22 distinct accounts on the DC01 server … password spraying"; usage log ×10.** |
| M06-05 | Confusion Matrix & Sensitivity Suite | P0 | Verified | `blue/src/blue_team/evaluation/confusion.py`; `test_service_and_integration.py` | TP/TN/FP/FN, P/R/F1 |

### M07 — Vendor-Neutral SOAR & Safe Containment (411 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M07-01 | Vendor-Neutral Action Abstraction | P1 | Verified | `soar/drivers/vendors.py` (FortiGate, Cisco ASA, iptables, Windows Firewall, AD); `lab_proxy.py`; `test_soar.py`; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | Vendor-neutral intents with per-driver truthful status. Promoted 2026-12-26: during a real CISO-approved containment the `lab_proxy`/`iptables`/`windows_firewall` drivers executed abstractly and reported honest per-driver status (dry-run — "no device in lab"). Only the lab proxy enforces; the other drivers stay dry-run without real devices/AD. |
| M07-02 | Tiered Autonomy & HITL Gate | P0 | Verified | `blue/src/blue_team/{auth.py,soar/safety.py}`; `blue/tests/unit/test_approval_safety.py`; `tests/e2e/run_blue_grc.sh` 18/18 | Unregistered assets always need approval; integrated approval needs a GRC session (soc_analyst or ciso); standalone needs BLUE_ANALYST_TOKEN. Incident, alert and containment reads are authenticated too; CORS is an allow-list. Activity after a closed incident opens a new one that needs approval. |
| M07-03 | Self-DoS & Allowlist Guardrails | P0 | Verified | `blue/src/blue_team/soar/safety.py`; `test_soar.py`, `test_approval_safety.py` | Refused by any IP, short name or FQDN, including GRC's firewall. The protected list is configuration, not derived from the registry. |
| M07-04 | Virtual Patch Validation & KPI Export | P1 | Verified | `blue/src/blue_team/{config.py,service.py,integration/retest.py}`, `blue/Dockerfile`; `test_live_replay.py`, `test_retest_and_kpi.py`; `docs/m07-04-live-replay-evidence.md` | Real PoC replay through Red's pinned/guarded transport run live against an authorized disposable lab (vulnerable/patched/scope-refused all correct). Opt-in via `BLUE_LIVE_REPLAY` (integrated + `BLUE_SCOPE_CONFIG`); lab-twin prediction is still never reported as evidence. |

### M08 — Standard-Neutral Regulatory RAG & AI Governance (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M08-01 | Pre-Loaded Core Regulatory KB | P0 | Verified | `grc/app/baselines/*.txt`; `regulatory_rag/baselines.py`; `grc/tests/test_baselines.py`; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | Promoted 2026-12-26: all 7 frameworks (ISO-27001/42001, PCI-DSS, GDPR, NIST-800-53/-30, EG-PDPL) seeded on a fresh install, served, and rendered live in the Regulatory Library GUI. Indexed as team-written summaries, labelled as not the official text. ISO-27001 includes the 93 Annex A identifiers; other sets are selections. Tested with the offline embedder only, not Ollama/Chroma; wording and identifiers need team review against authorized copies. |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | P1 | Verified | `regulatory_rag/{obligations.py,extraction.py,service.py}`; `GET /regulations/documents/{id}/obligations`; `grc/tests/test_obligations.py`; isolated stack 2026-12-25: CISO uploaded a synthetic PDF, it was indexed (Chroma) and obligations listed, live | Any uploaded text PDF is indexed at once and listed as obligations (type, actor, duty, clause, page). The CISO can upload (SRS persona); delete and re-index stay with the administrator. Rule-based English extraction, human check required; scanned PDFs (OCR) not supported. |
| M08-03 | Multi-Tier Policy Hierarchy Generator | P1 | Verified | `grc/app/modules/policy/service.py`; `test_api_regulatory.py::test_policy_generation_with_model` | Policy→Standard→SOP. Suite uses `DisabledLLM`→template; **live chat app-level-verified** via `POST /policies/generate` → `origin=ai_draft`, 3 levels (`docs/llm-application-verification-report.md` §3) |
| M08-04 | AI Model Governance Registry | P1 | Verified | `grc/app/{models,schemas}/ai_model.py`; `alembic/versions/0004_ai_model_governance.py`; `shared/fixtures/grc/ai_models.json`; `test_obligations.py`, `test_migrations.py`; **seeded-stack GUI** `docs/evidence/populated-stack-2026-12-26/12-M08-04-ai-governance.jpg` | Each model records privilege limits, data minimisation and GDPR/PDPL status (seeded as not_assessed) and the Blue detector's real evaluation figures. **Live in the seeded-stack GUI pass (2026-12-26, administrator): the AI Model Governance page lists all registered models — Red A-03 planner (autonomy/output-check/data-minimisation/fail-safe/logging) and the Blue detection models (blue-rf-1.2 threshold 0.45 over 2048 test windows, isolation-forest novelty, SHAP explainer) with live figures (2 low-confidence of 8 alerts) plus the ISO/IEC 42001 & PDPL/GDPR per-model assessment.** |

### M09 — Cross-Framework Compliance Intelligence (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M09-01 | Many-to-Many Control Mapper | P1 | Verified | `grc/app/modules/compliance/{rules,service}.py`; `test_phase456_pure.py::test_valid_mappings`, `test_api_phase456.py::test_classified_mappings`, `::test_framework_specific_mapping` | equivalent/overlap classes |
| M09-02 | Explainable Mapping Rationale | P0 | Verified | `grc/app/modules/compliance/service.py::draft_rationale`; `grc/tests/test_mapping_draft.py`; **closure evidence** `docs/evidence/closure-2026-12-26/M09-02-live-rationale.json` | SRS criterion: substantive legal/technical rationale + clause evidence per mapping, never relying solely on cosine/keyword overlap. **Verified live with real Ollama (closure audit 2026-12-26): `draft-rationale` on ISO-27001 A.8.24 ↔ NIST-800-53 SC-13 returned `model=ollama:qwen2.5:3b`, a substantive rationale, and two VERBATIM clause quotes checked present in each clause ("Set rules for cryptography and key management." / "Use approved cryptography."); an unrelated pair (GDPR Art.15 ↔ ISO A.5.15) was correctly returned `unrelated` — so it discriminates, not keyword-matches.** Ungrounded drafts are discarded; nothing is stored; a person submits and a second approves. |
| M09-03 | Compliance Gap & Drift Analyzer | P1 | Verified | `compliance/{drift.py,service.py}` (`GET /compliance/gap-analysis`: `drift`, `nuance_gaps`); `test_drift.py`; **closure evidence** `docs/evidence/closure-2026-12-26/M09-03-gap-and-drift.json` | SRS criterion: (a) gap where a control satisfies Framework A but misses nuances of B; (b) flag drift when Red exploits succeed. **Both verified live (closure audit 2026-12-26): (a) an approved overlapping mapping ISO-27001 A.5.15 ↔ NIST-800-53 AC-3 produced a nuance gap flagging AC-3 as "satisfied_elsewhere ISO A.5.15" with what_differs text; (b) a verified CWE-639 Red finding on db01 (ISO asset) flagged ISO-27001 A.5.15 as drift (recorded `implemented` but contradicted by the unfixed finding) via the reviewable CWE→clause table.** A simulated retest no longer clears a finding (M07-04). Shown in the UI (Gaps & Traceability). |
| M09-04 | End-to-End Traceability Graph | P1 | Verified | `compliance/service.py::traceability`; `test_drift.py`; **seeded-stack GUI** `docs/evidence/populated-stack-2026-12-26/11-M09-04-traceability-links.jpg` | Red findings, their risks and Blue incidents attach to the graph automatically (edges marked automatic). Shown in the UI as tables, not a drawn graph. **Live in the seeded-stack GUI pass (2026-12-26): `/compliance/traceability` returned 642 nodes / 329 edges / a 5-hop clause→control→policy→evidence→risk chain, and the Gaps & Traceability page rendered the live evidence links tying the posted Red finding `11111111…` to the Blue incidents (Password spraying, Kerberoasting) on dc01.corp.lab.** |

### M10 — Pluggable ISRM & Dynamic Threat Modeling (419 • P0–P1)
| ID | Feature | Pri | Status | Evidence | Notes |
|----|---------|-----|--------|----------|-------|
| M10-01 | Selectable ISRM Methodology Engine | P1 | Verified | `risk_engine/{methodologies,service}.py`; `PUT /risks/{risk_id}/methodology`; `test_methodologies_threats.py`, `test_api_risk_engine.py::test_a_user_selects_the_methodology_of_a_risk`; browser check | Six methods with weights exposed by the API. A user with risks:write selects the method per risk in the UI; history is appended and earned reductions are kept. The environment variable sets the default for new findings. The methods are simplified, "inspired by" versions. |
| M10-02 | AI-Assisted SPOF & STRIDE Modeler | P1 | Verified | `risk_engine/threat_model.py` (deterministic `build`); `risk_engine/spof.py` (articulation points); `GET /threat-model`; `test_methodologies_threats.py`; **closure evidence** `docs/evidence/closure-2026-12-26/M10-02-spof-stride.json` | SRS criterion: analyse asset architecture graphs to flag SPOFs and classify threats using STRIDE categories — this is the **deterministic** `build` (method "asset-type STRIDE table and dependency graph"), not the optional AI-suggest. **Verified live (closure audit 2026-12-26): `GET /threat-model` over 15 assets flagged 5 SPOFs (core-sw01 as an articulation point with 13 dependents; db01, dc01, flask-lab, fw01) and attached STRIDE-classified threats (spoofing, information_disclosure, denial_of_service, …) per asset.** The AI-suggestion route is a labelled, never-stored enhancement beyond the criterion. |
| M10-03 | Live Inherent Risk Elevation (Red hook) | P0 | Verified | `grc/app/modules/gateway/finding_service.py`, `risk_engine/service.py`; `grc/tests/test_integration_loop.py::test_closed_loop_single_exercise`; **seeded-stack GUI pass** `docs/populated-stack-acceptance-2026-12-26.md` | Promoted 2026-12-26: a verified finding ingested via API-03 raised inherent risk to 16 on its asset, shown live end-to-end in the Executive Posture GUI (ingests M01-04). |
| M10-04 | Live Residual Risk Recalc (Blue hook) | P0 | Verified | `grc/app/modules/risk_engine/service.py`; `test_integration_loop.py::test_residual_follows_later_retest_and_rollback`; `frontend/.../grc/pages/PosturePage.tsx`; **seeded-stack GUI** `docs/evidence/populated-stack-2026-12-26/{08-M10-04-residual-reduction-executed.jpg,10-lab-proxy-containment-rule.json}` | Residual follows every revision: executed reduces, a later patched retest adds its bonus, rollback restores; simulated changes nothing. **Validated end-to-end with a real (non-simulated) containment in the seeded disposable stack (2026-12-26): a CISO-approved `isolate_host` on dc01 ran the lab_proxy driver to status `executed` (not dry-run) — it wrote a genuine enforcement rule (`blue-264cc182bc8c`, isolate 172.22.0.71) that the nginx lab-proxy then `applied` (revision 1, 1 rule) — and GRC recomputed dc01 inherent 20 → residual 10 (Δ −10), shown live on the Posture page per-asset and in "latest change". No simulated containment was used as proof.** |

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
| M12-03 | CSIRT Escalation & Breach Clock | P1 | Verified | `workspaces/grc/{pages/BreachPage.tsx,flows.ts}`; GRC breach API; `test_api_phase456.py`; browser check | Countdown, CSIRT matrix and escalation. PDPL has no deadline until the CISO configures one (by design: no statutory period is invented); the CISO now picks the cited provision from a list, and configuring it was done in a browser against a throwaway GRC. |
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
**Engineering gaps (all external/environmental — code is in place):**
- **M05-02 (P0):** the Windows forwarder has never run against a real event log; needs a lab Windows VM and an agreed overhead budget. Full test package: `docs/m05-02-windows-vm-test-procedure.md`.
- **M05-01 / M05-03 (P0):** collectors pass on synthetic syslog/auditd records; final sign-off wants a capture from a real perimeter appliance (FortiGate/Suricata) and a real Linux lab host.
- **M06-04 / M09-02 / M10-02 — now Verified (closure audit 2026-12-26).** M06-04 and M09-02 were verified on the live Ollama application path; M10-02's criterion is met by the deterministic SPOF/STRIDE `build`. No longer open gaps. See the closure block above and `docs/capstone/closure-report-remaining-7.md`.

**Deliverables:**
1. **Reports (graded 15 pts × 3):** three 8–10pp PDFs, architecture diagram, division-of-work table, 3 demo videos — **not implemented**.
2. **Business Model Canvas** (Milestone-1) — **not implemented**.
3. **OpenAPI 3.0 freeze artifact** (vs runtime-only) for DEP-01 defense.
4. **Integration proof (Rubric Dim. 3, 20 pts):** shown in throwaway containers (e2e 18/18); still to be rehearsed on the rebuilt demo stack.

### Verification limitations (recorded explicitly)
- **Application-level Ollama smoke tests — completed (Phase 2, PASS).** The Blue/GRC suites still exercise the offline doubles, but the live Ollama embed/chat/generate paths are now verified through each app's own code path: Red planner `source=llm`, Blue triage 10/10 `ollama:…`, GRC `rag.ask`/`policy.generate` on Ollama+Chroma with `origin=ai_draft`. Evidence: `docs/llm-application-verification-report.md`.
- **M10-02:** Verified (closure audit 2026-12-26) on the deterministic SPOF/STRIDE `build` via live `GET /threat-model` (5 SPOFs, STRIDE per asset); the AI-suggest route is an optional, labelled, never-stored enhancement beyond the SRS criterion.
- **Stretch E-modules:** E02 (concept-drift) and E05 (FinOps metering) remain **Partial**; E06 (AI quality gates / provider fallback) remains **Not implemented**; E01/E03/E07 Not implemented; E04/E08 Partial.

> Mandatory core (M01–M12): **48 Verified / 2 Implemented / 0 Integrated / 1 Partial (51).** After the two seeded-stack campaigns **and the final SRS closure audit** (all 2026-12-26), the only non-Verified rows are the three **M05 telemetry-capture** requirements, each blocked by a genuine external hardware/OS dependency, not by missing code: **M05-02** (Partial — real Windows VM; `docs/m05-02-vm-package/`), **M05-01** (Implemented — real perimeter appliance/sensor) and **M05-03** (Implemented — real Linux host with an audit subsystem; the WSL2 kernel has none, probed). The closure audit completed M06-04, M09-02, M09-03 and M10-02 to Verified on the live application path (`docs/evidence/closure-2026-12-26/`, `docs/capstone/closure-report-remaining-7.md`). Promoted to Verified overall this session: M01-01/M01-02/M01-04/M01-06/M06-02/M06-03/M06-04/M07-01/M08-01/M08-04/M09-02/M09-03/M09-04/M10-02/M10-03/M10-04. **M10-04 was validated with a real executed containment (residual 20 → 10), not simulated.**
