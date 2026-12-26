# Blue Team (CNC 411) and GRC (CNC 419) — strict SRS compliance audit

**Date:** 2026-12-25 · **Branch:** `p2/chain-links`, working tree (including its uncommitted changes)
**Source of requirements:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf`, baseline v2.0
**Scope:** M05–M07 (Blue), M08–M12 (GRC), M01 integration. Red is covered only where it feeds them.

> The audit request was cut off at "Phase 4 — Requirement-by". This report reads it as a
> requirement-by-requirement assessment. Any instructions after that point are not covered.

## 1. Verdict

| Area | Requirements | Met | Partial | Not met |
|---|---|---|---|---|
| Blue (M05–M07) | 13 | 4 | 7 | 2 |
| GRC (M08–M12) | 19 | 10 | 8 | 1 |
| Integration (M01) | 6 | 4 | 2 | 0 |

**P0 requirements not met:** M07-02 (human approval gate) and M08-01 (pre-loaded regulatory knowledge base).
**Also failing:** M07-04 (P1): the virtual-patch re-test is simulated.

**GRC is a real backend** with persistence and working logic. Its gaps are content and depth.
**Blue has a real detection pipeline** but its response side and its link to GRC do not hold up:
as shipped, **1 of 8 incidents reaches GRC**.

"Met" means the behaviour exists in code and I found nothing that breaks it. It does not mean
production quality. "Partial" means some of the requirement's own wording is not satisfied.

## 2. What was run

| Check | Result |
|---|---|
| Blue test suite (`blue/.venv`) | 81 passed |
| GRC test suite (throwaway offline container, working-tree source) | 223 passed |
| Isolated Blue ↔ GRC run (two throwaway containers, private network, real HTTP) | see §3 |
| Offline probes of Blue (throwaway container) | see §3 and §4 |
| Running stack | logs and three non-secret settings read only; nothing changed |

Both suites pass while the defects below exist. The tests use Blue's own fixture assets or GRC's
own factories, never Blue against GRC's shipped registry.

Not run: live Ollama calls, the Red engine, the nginx lab proxy, the frontend in a browser.

## 3. Integration — the most serious findings

### 3.1 Blue and GRC describe different organisations
- GRC seeds 13 assets (`shared/fixtures/grc/assets.json`); Blue's fixtures and logs use 9
  (`blue/fixtures/api01_assets.json`). **They share no `asset_id`.**
- Host names differ (`dc01.corp.lab` in GRC, `dc01` in logs). `AssetRegistry.find` strips
  `.corp.lab` from the lookup key only, not from registry keys
  (`blue/src/blue_team/integration/assets.py:67-70`), so `dc01` never matches.
- IP ranges differ (GRC `10.10.x`, logs `172.22.0.x`).

Measured, Blue in integrated mode against GRC exactly as shipped:

| Result | Count |
|---|---|
| Incidents opened | 8 |
| Delivered to GRC | **1** (juice-shop) |
| "not sent: the affected address is not a registered asset" | 7 |

The shared Red fixture finding is also rejected by GRC (`404 Unknown asset_id`).

### 3.2 The unknown assets then bypass human approval (M07-02, P0)
An unmatched asset gets tier 4, and tier 3–4 runs automatically. In the same run:
- password spraying logged on `dc01` → `isolate_host` **executed automatically**;
- Kerberoasting logged on `dc01` → `disable_user` **executed automatically**.

After I registered Blue's host names in GRC, both correctly waited for approval as tier 1.
The gate logic works; the data it depends on does not.

### 3.3 Approval needs no credential
`blue/docker-compose.blue.yml` never passes `BLUE_ANALYST_TOKEN`, so `analyst_auth`
(`blue/src/blue_team/api.py:60`) allows everyone. Probe: `approve` with no header and
`analyst_id: "anybody"` returned 200 and executed. The running container has no token set.
Blue also sits on the lab network at `172.20.0.11` with CORS `*`, so the network Red attacks can
reach approve, reject and rollback.

### 3.4 "Patched" is not tested (M07-04)
The service always builds `LabTwinReplayer` (`service.py:151`). It sends no packet
(`integration/retest.py:26`): it assumes the target is vulnerable as the PoC says, then checks
Blue's own block rules. `RedLibraryReplayer` (`retest.py:222`) is never instantiated.

Measured: on a network with **no Juice Shop at all**, Blue reported `patched`, control `passed`,
marked the incident resolved, and GRC lowered residual risk from **16 to 8**.

### 3.5 Simulated actions are reported as executed
`service.py:294` sets `executed` when every driver result is `simulated`. `disable_user` has only
a dry-run driver, yet GRC received it as executed. GRC then lowers residual risk
(`incident_service.py:148-150`) for an action nobody performed.

### 3.6 Other integration gaps
| Gap | Evidence |
|---|---|
| Incidents are lost on restart (saved, never loaded); revisions and pending approvals go with them | probe: 7 incidents, 0 after restart |
| The offline queue is never resent: `flush_outbox()` is called only by tests | code search |
| No 30 s findings polling; `poll_findings_sec` is unused | code search |
| Integrated compose reads bundled samples, not live lab logs, and never auto-ingests | `docker-compose.blue.yml:21,24`; running container matches |
| MTTD is derived from log time plus processing time, not from when Blue actually detected | `service.py:192` |

### 3.7 What does work end to end
API-01 (13 assets, 13 ms) · API-03 accepts a correctly addressed finding and raises inherent risk ·
API-04 stores incidents and higher revisions · residual recalculation · AAR draft generated
automatically when an exercise ends.

## 4. Blue Team, requirement by requirement

| ID | Pri | Requirement | Verdict | Why |
|---|---|---|---|---|
| M05-01 | P0 | Multi-vendor perimeter collector | **Partial** | FortiGate and Suricata parsers are real, but ingestion reads files from a directory (`normalizer.py:78-96`). No syslog listener or API receiver. No Cisco. |
| M05-02 | P0 | Windows/AD artifact collector | **Partial** | Parses the key Security and Sysmon IDs. No host agent or forwarder, so "without degrading host performance" is not shown. |
| M05-03 | P0 | Linux auth/syslog/auditd collector | **Partial** | sudo, sshd, cron work. Abnormal sockets expect `daddr=`/`dport=` (`linux.py:131`), which real auditd does not emit. Probe with real-format records: no destination, `SOCKADDR` dropped. |
| M05-04 | P0 | Unified ECS/OCSF normalizer | **Met** | All named fields present, deduplicated, sorted, schema-checked. |
| M06-01 | P1 | Deterministic correlation rules | **Met, with a defect** | Spraying, Kerberoasting, ARP and more. Only the largest burst per source is evaluated (`rules.py:92-101`): two sprays two hours apart produced 1 hit. |
| M06-02 | P1 | Behavioral ML detector | **Partial** | Real RandomForest and IsolationForest; auth bursts and DNS entropy. **No lateral-movement graph.** Train and test data come from the same generator. |
| M06-03 | P0 | XAI on every detection and recommendation | **Partial** | SHAP, reasons and evidence exist in Blue. Rule alerts with no ML window send GRC a placeholder (`value 1.0, shap 0.0`). API-04 carries the primary alert only, with no log evidence. |
| M06-04 | P1 | LLM/RAG triage with MITRE and asset context | **Partial** | TF-IDF over 15 techniques, template fallback. Briefs are per alert, not per correlated incident, and lack asset context when the asset is unmatched (§3.1). |
| M06-05 | P0 | Confusion matrix and sensitivity trade-off | **Met** | Computed, with threshold sweep. Hybrid: TP 90, TN 1947, FP 11, FN 0, F1 0.942 (committed report, not regenerated). Data is self-generated. |
| M07-01 | P1 | Vendor-neutral actions | **Partial** | Good abstraction, but only the lab proxy acts. FortiGate, iptables and AD are dry-run; no Cisco or Windows Firewall. Host isolation blocks only traffic through the proxy. |
| M07-02 | P0 | Tiered autonomy and HITL gate | **Not met** | Critical-asset actions auto-execute as shipped (§3.2); approval is unauthenticated (§3.3). |
| M07-03 | P0 | Self-DoS allowlist | **Met** | Protected IPs, hosts and users are refused. Static lab list; hosts are matched by name. |
| M07-04 | P1 | Virtual patch validation and KPI export | **Not met** | Re-test is simulated (§3.4). KPI fields do reach GRC, but their timing basis is weak (§3.6). Request bodies are not inspected. |

## 5. GRC, requirement by requirement

| ID | Pri | Requirement | Verdict | Why |
|---|---|---|---|---|
| M08-01 | P0 | Pre-loaded regulatory knowledge base | **Not met** | No regulatory text ships (`catalog.py:3`). A fresh install reports all seven frameworks `unavailable`. |
| M08-02 | P1 | Unseen PDF ingestion into obligations | **Partial** | Real upload, clause split, page citations, indexing. Output is text chunks (optionally one requirement per numbered clause), not structured technical/administrative obligations. No OCR. |
| M08-03 | P1 | Policy → Standard → SOP | **Met** | Linked three-level drafts from cited text, versioned, CISO approval. I ran it only with the model disabled (tests). |
| M08-04 | P1 | AI model governance registry | **Partial** | Red, Blue and GRC models registered with review. No field for autonomous privilege limits, data-minimisation assessment or PDPL/GDPR compliance status; evaluations and requirements are empty. |
| M09-01 | P1 | Many-to-many control mapping | **Met** | Four classifications, set by a person. Empty until text is loaded. |
| M09-02 | P0 | Explainable mapping rationale | **Met** | Rationale (40+ characters) plus evidence and a second reviewer; similarity only suggests. Quality of the text is not checkable. |
| M09-03 | P1 | Gap and drift analyzer | **Partial** | Gap counts work. Drift is checked only when someone sets a status with the finding attached: a new exploit does not flag a control already marked implemented. |
| M09-04 | P1 | End-to-end traceability | **Partial** | Graph exists. Red/Blue links appear only where a person attached the evidence. |
| M10-01 | P1 | Selectable ISRM methodologies | **Partial** | Three "inspired" formulas: ISO 27005, NIST 800-30, OCTAVE Allegro. **CRAMM, MEHARI and EBIOS are missing.** Selected by environment variable. |
| M10-02 | P1 | AI-assisted SPOF and STRIDE | **Partial** | Deterministic graph SPOF; STRIDE is copied from Red's finding. No AI assistance. |
| M10-03 | P0 | Inherent risk rises on Red findings | **Met** | Verified in the isolated run. |
| M10-04 | P0 | Residual recalculation and before/after display | **Partial** | Recalculates and keeps history via API. The UI shows totals only, not before/after deltas. It trusts Blue's unverified claims (§3.4, §3.5). |
| M11-01 | P1 | Four treatment strategies | **Met** | Mitigate, transfer, avoid, accept (API). |
| M11-02 | P1 | Budget-constrained optimizer | **Met** | Real 0/1 integer programme (PuLP), checked against brute force in tests. |
| M11-03 | P0 | CISO sign-off | **Met** | `PENDING_CISO_APPROVAL`, password re-entry, no self-approval, signed record. Status edits cannot set "accepted". |
| M12-01 | P0 | RTO + WRT ≤ MTD, RPO separate | **Met** | Enforced on create and edit (`bia_rules.py:34`). |
| M12-02 | P1 | Recovery site and SLA auditor | **Met** | Rule-based site choice; keyword SLA scan of text PDFs. |
| M12-03 | P1 | CSIRT and breach clocks | **Partial** | GDPR 72 h built in. **Egypt PDPL has no deadline** until an admin configures it from an uploaded copy. |
| M12-04 | P1 | Automated AAR | **Met** | Generated from incident timelines against tier SLAs. Its numbers are only as good as Blue's timestamps. |

**GRC usability note:** the unified frontend's GRC pages are almost entirely read-only
(`frontend/src/api/grc-read.ts:14`). Uploads, BIA entry, optimizer runs and CISO decisions have
to be done through the API.

## 6. Integration requirements (M01)

| ID | Pri | Verdict | Why |
|---|---|---|---|
| M01-01 Asset registry | P0 | **Met** | Required asset types, owners, tiers 1–4, synthetic. |
| M01-02 API-01 | P0 | **Met** | All fields; 13 ms. |
| M01-03 Exercise tagging | P0 | **Met** | Code and tests, tag kept out of ML features; not exercised live. |
| M01-04 API-03 findings | P0 | **Met** | Verified-only, JSON and SARIF, schema and cross-field checks. |
| M01-05 API-04 incidents | P0 | **Partial** | The endpoint is sound; Blue delivers 1 of 8 as shipped. |
| M01-06 Role workspaces | P1 | **Partial** | GRC has real RBAC and audit. Blue has no roles and no enforced authentication. |

Stretch items touching these teams: E02-01 (drift fallback) is partial — there is a
low-confidence band but no drift detector. I found no E03-01 (conflicting obligations) detector.

## 7. Corrections to `docs/srs-compliance-matrix.md`
Do not submit it as it stands.

| ID | It says | Found |
|---|---|---|
| M10-01 | Verified: OCTAVE/CRAMM/MEHARI/EBIOS/27005 | CRAMM, MEHARI, EBIOS do not exist |
| M08-01 | Verified | No text is pre-loaded |
| M07-02 | Verified | Fails in the integrated configuration |
| M07-04 | Integrated + Verified | Re-test is simulated |
| M05-01, -03 | Verified | File-only; socket detection fails on real auditd |
| M06-02, -03, M07-01 | Verified | Partial (§4) |
| M01-05 | Integrated | Most incidents are never sent |

## 8. Fix order

| # | Fix | Owner | Closes |
|---|---|---|---|
| 1 | One shared asset registry (IDs, host names, IPs) for GRC, Blue fixtures and log generator | Blue + GRC | §3.1, M01-05 |
| 2 | Unknown target → require approval, not auto-execute | Blue | §3.2 |
| 3 | Require an analyst token (fail closed) and pass it in compose | Blue | §3.3 |
| 4 | Use the real replayer in integrated mode; report `inconclusive` if it cannot run | Blue | M07-04 |
| 5 | Never report all-simulated actions as `executed` (needs a contract decision on the status) | Blue + GRC | §3.5 |
| 6 | Reload incidents on start, resend the queue, poll findings, read live logs | Blue | §3.6 |
| 7 | Ship or script-load authorized regulatory text (check each licence) | GRC | M08-01 |
| 8 | Add CRAMM, MEHARI, EBIOS, or agree a narrower scope with the instructor | GRC | M10-01 |
| 9 | Flag implemented controls when a new finding contradicts them; show before/after deltas | GRC + frontend | M09-03, M10-04 |

Red-side note for integration: Red's fixtures and target scope must use the same registry chosen
in fix 1.
