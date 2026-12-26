# CNC 418 — Red Team / Offensive Engine Report

**Subsystem:** Red (`red/`) · **Status: 13 / 13 mandatory requirements Verified**
**Date:** 2026-12-26 · **Authoritative status:** `docs/srs-compliance-matrix.md`

---

## 1. Overview

The Red subsystem is an autonomous offensive engine that operates against a **disposable, hard-coded
allowlisted** lab range. It takes asset-criticality context from GRC (API-01), runs reconnaissance
and multi-domain attacks, orchestrates stateful attack chains, and — critically — **verifies** every
finding with a deterministic replay gate before exporting it (JSON + SARIF 2.1.0) to GRC over API-03.
An LLM attack planner is present but strictly **advisory**: it only reorders hypotheses Red already
generated and can never assert that a vulnerability exists.

Design principle: **no finding leaves Red unverified.** A deterministic verification gate, not the
model, decides truth (ADR-003). This is the backbone of the platform's anti-hallucination posture.

## 2. Requirements delivered (all Verified)

### M02 — Autonomous recon & multi-domain offense
| ID | Feature | Notes |
|----|---------|-------|
| M02-01 | GRC-Driven Target Prioritization | Attack order driven by API-01 criticality tiers |
| M02-02 | Web & Session Exploitation | Incl. boolean-blind SQLi and session fixation, now exported as verifiable findings (ADR-005 §5/§6) |
| M02-03 | Business Logic & Access Control | IDOR / privilege-boundary probes |
| M02-04 | LLM & ML Endpoint Red Teaming | Offline-only against the lab chatbot (no live external target) |
| M02-05 | Mobile Backend & API Analyzer | API surface and backend checks |

### M03 — Stateful attack-chain orchestration
| ID | Feature | Notes |
|----|---------|-------|
| M03-01 | Persistent Session & Memory Store | State survives across steps |
| M03-02 | Reflection & Parser Context Inspector | Feeds chain decisions |
| M03-03 | Multi-Step Attack Chain Planner | Chains verified primitives into a documented path |
| M03-04 | Loop Prevention & Rate Governor | Bounds autonomy; prevents runaway/self-DoS |

### M04 — Programmatic verification, sandboxing & SARIF
| ID | Feature | Notes |
|----|---------|-------|
| M04-01 | Hard-Coded Target Allowlist | Out-of-scope targets refused (demonstrated in M07-04 replay) |
| M04-02 | Headless Browser & OOB Verifier | Real replay via headless browser + out-of-band channel |
| M04-03 | Anti-Hallucination Gate | Only replay-verified findings are emitted (ADR-003) |
| M04-04 | Chained JSON & SARIF 2.1.0 Exporter | Exports chain finding + valid SARIF to GRC (API-03) |

## 3. Key design decisions
- **Verification before export (ADR-003):** the PoC field is populated only from a successful
  `PocReplay`, never model-constructed. Findings bind to the GRC *active* exercise or are refused.
- **Advisory-only AI planner (A-03):** data minimisation (opaque item ids, family, technique, CVSS
  — no host, no credentials); any output that is not an exact permutation of the input is rejected;
  120 s timeout, unreachable server or invalid JSON all fall back to the deterministic order; Red
  runs fully with no LLM at all.
- **Scope safety:** a hard-coded allowlist and a rate governor make the engine safe to run
  unattended against the lab only.

## 4. Verification evidence
- **2981 tests passed, 1 skipped** (adds ADR-005 §5/§6 probes).
- **M07-04 live replay** (cross-subsystem, exercised here): against a disposable lab, vulnerable /
  patched / scope-refused all resolved correctly — `docs/m07-04-live-replay-evidence.md`.
- **API-03 ingestion** verified end-to-end (Red → GRC): a posted verified finding auto-elevates the
  asset's inherent risk in the GRC posture GUI (see M10-03 evidence in
  `docs/populated-stack-acceptance-2026-12-26.md`).
- **Live LLM planner** path (`source=llm`) verified in `docs/llm-application-verification-report.md`.

## 5. Limitations (honest)
- **M02-04 LLM/ML red teaming** is offline-only — there is no live external chat target in scope;
  the lab chatbot stands in. Indirect-injection / RAG / multi-turn attack modes are not implemented
  (recorded in memory `ai-pentest-implementation-status`).
- All offense runs against the **disposable lab only**; nothing targets production or third parties.
