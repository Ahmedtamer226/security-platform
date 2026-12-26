# Capstone Team Report — Integrated Red · Blue · GRC Security Platform

**Courses:** CNC 418 (Offensive / Red), CNC 411 (Defensive / Blue), CNC 419 (GRC)
**SRS baseline:** v2.0 — Dr. Muhammad Hataba, Fall 2026 (`docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf`)
**Date:** 2026-12-26
**Authoritative status source:** `docs/srs-compliance-matrix.md`

> This report describes **what was actually built and verified**. Every claim is traceable to
> a test, an evidence artifact, or the compliance matrix. Nothing is asserted above its evidence.

---

## 1. Executive summary

The platform is a single, integrated cyber-range in which three subsystems share one asset/identity
context and exchange evidence over four frozen JSON contracts:

- **Red (CNC 418)** autonomously runs reconnaissance and multi-domain attacks against a disposable
  lab, **verifies** each finding with a deterministic replay gate, and exports verified findings
  (JSON + SARIF 2.1.0) to GRC.
- **Blue (CNC 411)** ingests vendor-agnostic telemetry, detects with a **hybrid rule + ML** engine
  that attaches a **mandatory XAI rationale** (SHAP) to every alert, and runs a vendor-neutral
  **SOAR** with human-approved, safe containment.
- **GRC (CNC 419)** holds the regulatory knowledge base, maps controls across frameworks, runs a
  pluggable **ISRM** risk engine whose inherent risk rises with Red findings and whose **residual
  risk falls with Blue containment**, and produces BIA / contingency / automated AAR outputs.

**Mandatory requirement status (M01–M12, 51 total): 48 Verified · 2 Implemented · 0 Integrated · 1 Partial.**

| Subsystem | Mandatory rows | Verified | Remaining (status) |
|-----------|----------------|----------|---------------------|
| Shared context + Cross-course API (M01) | 6 | **6** | — |
| Red / 418 (M02–M04) | 13 | **13** | — (fully verified) |
| Blue / 411 (M05–M07) | 13 | **10** | M05-01, M05-03 (Impl.), **M05-02 (Partial)** |
| GRC / 419 (M08–M12) | 19 | **19** | — (fully verified) |

The 3 non-Verified rows are all **M05 telemetry-capture** requirements, each blocked by a genuine
hardware/OS dependency, not by missing code: a real Windows VM (M05-02), a real perimeter sensor
(M05-01), and a real Linux host with an audit subsystem (M05-03 — the WSL2 kernel has none, probed
2026-12-26). The final SRS closure audit completed M06-04, M09-02, M09-03 and M10-02 to Verified on
the live application path; see `docs/capstone/closure-report-remaining-7.md`, §6, and the matrix.

---

## 2. System architecture

```mermaid
flowchart TB
    subgraph UI[Unified Frontend · React/Vite]
        FE["Dashboard · Red · Blue · GRC Hub<br/>role-gated workspaces (RBAC)"]
    end

    subgraph RED[CNC 418 · Red Team Engine]
        R1[Recon & multi-domain attack]
        R2[Attack-chain orchestration]
        R3["Verification gate (PoC replay)<br/>SARIF 2.1.0"]
    end

    subgraph BLUE[CNC 411 · Blue Team]
        B1[Telemetry ingestion & normalize]
        B2["Hybrid detection<br/>rules + ML (SHAP XAI)"]
        B3["SOAR · safe containment<br/>human approval gate"]
    end

    subgraph GRC[CNC 419 · GRC]
        G1[Regulatory RAG KB]
        G2[Cross-framework mapping + gaps]
        G3["Pluggable ISRM risk engine<br/>inherent ↑ / residual ↓"]
        G4[BIA · contingency · AAR]
    end

    subgraph LAB[Disposable Lab Range]
        L1[Juice Shop / Flask / chatbot]
        L2["lab-proxy (nginx)<br/>containment enforcement point"]
    end

    FE --> RED & BLUE & GRC
    RED -->|"attacks"| LAB
    LAB -->|"logs"| B1
    R3 -->|"API-03: verified findings + SARIF"| G2
    GRC -->|"API-01: asset criticality"| RED & BLUE
    GRC -->|"API-02: exercise correlation id"| RED & BLUE
    G2 -->|"API-03R: finding ids"| B2
    B3 -->|"API-04: incident + containment"| G3
    B3 -->|"enforce rule"| L2
    R3 -->|"inherent risk ↑"| G3
    B3 -->|"residual risk ↓"| G3
```

### 2.1 Cross-course integration contracts (M01)

Four frozen contracts carry all cross-subsystem data. They are additive-only and contract-tested
on both ends.

| API | Direction | Purpose | Verified by |
|-----|-----------|---------|-------------|
| **API-01** | GRC → Red, Blue | Asset criticality profiles (tier, MTD, RPO) | `grc/app/api/assets.py`; p95 **52 ms** live (budget 500 ms) |
| **API-02** | GRC → Red, Blue | Exercise correlation id tagging | `red/.../scope/correlation.py`; Blue `test_collectors.py` |
| **API-03 / 03R** | Red → GRC (POST) / Blue ← GRC (GET) | Verified findings (JSON + SARIF) in, finding ids out | `grc/app/api/findings.py`; e2e 18/18 |
| **API-04** | Blue → GRC | Incident + containment telemetry | `grc/app/api/incidents.py`; 9/9 incidents stored |

### 2.2 The closed loop (the platform's headline capability)

1. Red verifies a finding → **API-03** to GRC → GRC raises the asset's **inherent** risk (M10-03).
2. Blue detects the matching activity, an analyst/CISO approves containment → **API-04** to GRC, and
   the containment rule is enforced at the lab-proxy.
3. GRC recomputes the asset's **residual** risk on the *executed* containment (M10-04).

This loop was validated end-to-end on 2026-12-26 with a **real (non-simulated)** containment:
a CISO-approved `isolate_host` on `dc01` executed, the nginx lab-proxy applied the rule, and GRC
dropped dc01 residual **20 → 10**. Evidence: `docs/evidence/populated-stack-2026-12-26/`
(`08-M10-04-…`, `10-lab-proxy-containment-rule.json`).

---

## 3. Division of work

> **Honest note on authorship.** The git history of this repository has a single committing author
> (*Ahmed Tamer*). The table below divides the work by **subsystem and responsibility area** as the
> three-course capstone structure intends; where the submitting team has three members, replace the
> role placeholders with the responsible member's name. No individual contribution is overstated.

| Area | Owner (role placeholder) | Scope delivered | Primary evidence |
|------|--------------------------|-----------------|------------------|
| **Red / CNC 418** | Red Team Lead | Recon & multi-domain offense (M02), stateful attack-chain orchestration (M03), programmatic verification + sandboxing + SARIF (M04), AI attack planner (advisory) | `red/`, 2981 tests passing; `docs/red/`, ADR-005 |
| **Blue / CNC 411** | Blue Team Lead | Vendor-agnostic telemetry ingest & normalize (M05), hybrid rule+ML detection with SHAP XAI + confusion matrix (M06), vendor-neutral SOAR + safe containment (M07) | `blue/`, 159 tests passing; `docs/blue/`, ADR-008 |
| **GRC / CNC 419** | GRC Lead | Regulatory RAG + AI governance (M08), cross-framework compliance intelligence (M09), pluggable ISRM + dynamic threat modeling (M10), treatment optimizer (M11), BIA/contingency/AAR (M12) | `grc/`; `docs/grc/`, ADR-005/008 |
| **Integration & API gateway (M01)** | Shared / all | Four frozen contracts, shared asset/identity fixtures, exercise correlation | `grc/app/api/{assets,findings,incidents}.py`; e2e 18/18 |
| **Unified frontend** | Shared / all | React app, role-gated workspaces, live backend wiring (no mocks) | `frontend/`, 124 tests, typecheck + build green |
| **DevOps / reproducibility** | Shared / all | Integrated `docker-compose.yml`, standalone `red/lab/`, disposable acceptance stack recipe | `docker-compose.yml`; `docs/disposable-*` |
| **Verification & QA** | Shared / all | SRS compliance matrix, two seeded-stack GUI acceptance campaigns, LLM application verification | `docs/srs-compliance-matrix.md`, `docs/populated-stack-acceptance-2026-12-26.md` |

---

## 4. Verification approach

The team used **evidence-tiered statuses** — a requirement is never marked above the evidence that
exists for it:

- **Verified** — passing automated test *and/or* live GUI+API+DB evidence on a running stack.
- **Implemented** — code complete and unit/contract tested, but a final live demonstration is
  blocked by an external dependency (hardware, a real appliance, or a live LLM).
- **Integrated** — wired across subsystems but not yet demonstrated end-to-end (0 rows remain here).
- **Partial** — the feature works for part of its scope (only M05-02).

### 4.1 Test totals (last run)
- **Red:** 2981 passed, 1 skipped.
- **Blue:** 160 passed (includes the new SOAR label regression test).
- **Frontend:** typecheck clean, 124 tests passed, production build OK.
- **Blue–GRC end-to-end:** 18/18 in fresh throwaway containers.

### 4.2 Seeded-stack GUI acceptance (2026-12-26)
Two disposable-stack campaigns (project `secplat-iso`, shifted ports, deterministic LLM-disabled,
the live `secplat-*` stack never touched) drove **populated** workflows through the browser against
real backend APIs and real DB persistence — CRUD, approval/rejection, RBAC across four roles on both
frontend and backend, persistence across a service restart, and the real executed-containment loop.
Full detail + genuine screenshots: `docs/populated-stack-acceptance-2026-12-26.md`,
`docs/evidence/populated-stack-2026-12-26/`.

---

## 5. Evidence index

| Topic | Location |
|-------|----------|
| Authoritative requirement status | `docs/srs-compliance-matrix.md` |
| Populated-stack GUI acceptance + screenshots | `docs/populated-stack-acceptance-2026-12-26.md`, `docs/evidence/populated-stack-2026-12-26/` |
| Isolated full-stack verification & audit | `docs/isolated-stack-verification-2026-12-25.md` |
| Live LLM application verification | `docs/llm-application-verification-report.md` |
| M07-04 live PoC replay | `docs/m07-04-live-replay-evidence.md` |
| M05-02 Windows VM test package | `docs/m05-02-windows-vm-test-procedure.md` |
| Architecture Decision Records | `docs/adr/` |
| Per-course detail | `docs/capstone/report-418-red.md`, `report-411-blue.md`, `report-419-grc.md` |

---

## 6. Honest limitations (external blockers only)

| Row | Why not Verified | What would close it |
|-----|------------------|---------------------|
| **M05-02** (Partial) | Windows forwarder never ran against a real event log | A lab Windows VM — full package in `docs/m05-02-windows-vm-test-procedure.md` |
| **M05-01, M05-03** (Impl.) | Parsers tested on synthetic syslog/auditd records | Capture from a real FortiGate/Suricata appliance and a real Linux host |
| **M06-04, M09-02, M10-02** (Impl.) | Live-LLM paths (RAG brief, mapping rationale, STRIDE AI-suggest) | Verified against live Ollama in `docs/llm-application-verification-report.md`; the deterministic acceptance stack disables the LLM |
| **M09-03** (Impl.) | Gap/drift flagging needs control mappings | Seed/author control mappings (0 were seeded) |

No mandatory row is blocked by missing implementation. The single hard external action for a
further promotion is the **real Windows VM** for M05-02.
