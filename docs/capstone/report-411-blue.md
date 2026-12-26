# CNC 411 — Blue Team / Defensive Report

**Subsystem:** Blue (`blue/`) · **Status: 10 / 13 mandatory Verified, 2 Implemented, 1 Partial**
**Date:** 2026-12-26 · **Authoritative status:** `docs/srs-compliance-matrix.md`

---

## 1. Overview

The Blue subsystem turns vendor-agnostic telemetry into explained detections and safe, human-approved
containment. It normalizes logs into a unified schema, detects with a **hybrid rule + ML** engine,
attaches a **mandatory XAI rationale** (SHAP) to every alert, correlates alerts into incidents, and
runs a **vendor-neutral SOAR** whose containment actions require a human (HITL) approval and never
harm protected assets. Incidents and containment outcomes flow to GRC over API-04, closing the
inherent→residual risk loop.

Design principle: **every alert explains itself.** No detection reaches an analyst (or GRC) without a
machine-readable rationale — rule conditions for rule hits, SHAP feature contributions for ML hits.

## 2. Requirements delivered

### M05 — Vendor-agnostic telemetry ingestion & normalization
| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| M05-01 | Multi-Vendor Perimeter Collector | **Implemented** | FortiGate/Suricata over syslog + authenticated HTTP; tested on synthetic records over loopback |
| M05-02 | Windows & AD Artifact Collector | **Partial** | Forwarder code complete; never run against a real Windows event log — see `docs/m05-02-windows-vm-test-procedure.md` |
| M05-03 | Linux Host & Auditd Collector | **Implemented** | Auditd records grouped by serial; SOCKADDR decoded (v4/v6); tested on hand-built records |
| M05-04 | Unified Schema Normalizer (ECS/OCSF) | **Verified** | Normalizes all sources to one schema |

### M06 — Hybrid detection, XAI & confusion matrix
| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| M06-01 | Deterministic Correlation Rule Engine | **Verified** | Every non-overlapping burst evaluated |
| M06-02 | Behavioral ML Anomaly Detector | **Verified** | blue-rf-1.2 @ threshold 0.45; test set TP 100 / FP 21 / FN 0; live SHAP in GUI |
| M06-03 | Mandatory XAI Rationale Engine | **Verified** | Every alert carries rule evidence + SHAP + raw rows; no placeholders |
| M06-04 | LLM/RAG Alert Triage & MITRE | **Verified** | Live Ollama 10/10 briefs (0 fallback), MITRE + asset-criticality RAG; closure audit 2026-12-26 |
| M06-05 | Confusion Matrix & Sensitivity Suite | **Verified** | TP/TN/FP/FN, P/R/F1, threshold trade-off |

### M07 — Vendor-neutral SOAR & safe containment (all Verified)
| ID | Feature | Notes |
|----|---------|-------|
| M07-01 | Vendor-Neutral Action Abstraction | One intent → many driver back-ends (FortiGate, ASA, iptables, Windows FW, AD, lab-proxy) |
| M07-02 | Tiered Autonomy & HITL Gate | Auto-containment only for tier 3–4 at confidence ≥ 0.8; tier 1–2 always need an analyst |
| M07-03 | Self-DoS & Allowlist Guardrails | Protected IPs/hosts/accounts are never contained |
| M07-04 | Virtual Patch Validation & KPI Export | Live replay of patched vs vulnerable; KPIs — `docs/m07-04-live-replay-evidence.md` |

## 3. Key design decisions
- **Hybrid detection with mandatory XAI (M06-02/03):** rule hits attribute confidence to the rule;
  ML hits carry SHAP contributions (e.g. password-spray alert scored 0.956 from a 0.501 base, driven
  by `auth_fail_count=22` +0.308 and `auth_distinct_users=22` +0.276). Verified live in Alert Triage —
  `docs/evidence/populated-stack-2026-12-26/13-M06-02-03-shap-rationale.jpg`.
- **Safe-by-default containment (M07-02/03):** firewall and AD drivers run as dry-runs; only the
  lab-proxy driver enforces in the lab; protected assets are never contained; a human approves
  tier-1/2 actions. Approver roles = {soc_analyst, ciso}; admin is reader-only (separation of duties).
- **Real enforcement path (M07-01 → M10-04):** on CISO approval the lab_proxy driver writes a rule
  to the shared containment volume; the nginx lab-proxy applies it as a live 403. This produced the
  real, non-simulated residual-risk drop on 2026-12-26 (dc01 residual 20 → 10).

## 4. Verification evidence
- **160 tests passed** (incl. the new regression test locking the `isolate_host` label/IP behaviour,
  `blue/tests/unit/test_soar.py`).
- **Seeded-stack GUI pass:** Blue's pipeline genuinely produced 8 incidents from seeded telemetry;
  CISO approval + rejection, full audit chain-of-custody, and the executed-containment loop were all
  driven through the browser — `docs/populated-stack-acceptance-2026-12-26.md`.
- **Confusion matrix** artifacts: `blue/reports/confusion_matrix.{md,png}`, `threshold_tradeoff.png`.

## 5. Limitations (honest, external only)
- **M05-02 (Partial):** needs a real Windows VM + agreed overhead budget — full package prepared in
  `docs/m05-02-vm-package/`. Kept Partial deliberately; no VM result is claimed.
- **M05-01 / M05-03 (Implemented):** parsers complete; the only gap is capture from a real perimeter
  sensor (M05-01) and a real Linux host with an audit subsystem (M05-03 — the WSL2 kernel has none,
  probed 2026-12-26). Ready-to-run package: `docs/m05-telemetry-vm-package/`.
- **M06-04 — now Verified** (closure audit 2026-12-26): 10/10 live Ollama analyst briefs grounded in
  MITRE + asset criticality (`docs/llm-application-verification-report.md`).
