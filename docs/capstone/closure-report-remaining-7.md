# SRS Closure Audit — the 7 remaining requirements (2026-12-26)

Each row is audited against its **exact SRS acceptance criteria** (SRS v2.0, pp. 7, 8, 11). For each:
the criterion, current implementation, what was missing, blocker type, evidence found/added, and the
final status. Completions used the real application path on live backends — never code presence,
unit tests, documentation, or simulated behaviour alone.

**Method / safety.** A disposable standalone GRC (`secplat-iso/grc:test`, ephemeral SQLite, baselines
+ fixtures seeded) was wired to a **throwaway Ollama container that mounted secplat's model volume
read-only** (`secplat_ollama-models:ro`) — real inference, zero writes to secplat. The running
`secplat-*` stack was never touched; the disposable GRC and Ollama were removed afterward; secplat
confirmed intact (10 containers, 7 volumes). No git operations.

**Outcome: 4 of 7 completed to Verified; 3 (all M05) are genuine external dependencies.**
Mandatory totals moved **44 → 48 Verified / 2 Implemented / 1 Partial (51)**.

---

## M06-04 — LLM/RAG Alert Triage & MITRE Mapping (P1) → **Verified**
- **SRS criterion:** "Contextualize correlated alerts using a MITRE ATT&CK + GRC asset-criticality RAG
  pipeline to generate concise analyst incident briefs."
- **Implementation:** `blue/src/blue_team/triage/rag.py` — a TF-IDF retriever over a local MITRE KB
  (`mitre_kb.json`) with an always-included exact MITRE-ID match, augmented with the asset's API-01
  context (tier, MTD, applicable standards), feeding an LLM brief with a template fallback.
- **What was missing:** a live-LLM run (the row previously said "Live Ollama not rerun").
- **Blocker type:** none — live Ollama is available.
- **Evidence:** `docs/llm-application-verification-report.md` (Phase 2) + closure audit: **10/10 alerts
  briefed by `ollama:qwen2.5:3b-instruct-q4_K_M`, 0 template fallbacks**, each grounded in the alert's
  MITRE techniques and the asset's criticality, with a usage log of 10 calls.
- **Status: Verified** — the criterion (MITRE + asset-criticality RAG → analyst briefs) is met on the
  live path with real briefs, not fixtures.

## M09-02 — Explainable Mapping Rationale Generator (P0) → **Verified**
- **SRS criterion:** "Provide substantive legal/technical rationale and clause evidence for every
  proposed mapping — never relying solely on cosine similarity or keyword overlap."
- **Implementation:** `grc/app/modules/compliance/service.py::draft_rationale` — the LLM drafts a
  rationale and must quote both clauses verbatim; a draft whose quotes are not found in the clause
  text is discarded; nothing is stored; a person submits and a second person approves.
- **What was missing:** a live-LLM run (previously "tested with a stub model, not real Ollama").
- **Blocker type:** none — live Ollama available.
- **Evidence (`M09-02-live-rationale.json`):** live `POST /compliance/mappings/draft-rationale` on
  **ISO-27001 A.8.24 ↔ NIST-800-53 SC-13** returned `model=ollama:qwen2.5:3b`, a substantive
  rationale, and two **verbatim** quotes verified present in each clause ("Set rules for cryptography
  and key management." / "Use approved cryptography."). An unrelated pair (GDPR Art.15 ↔ ISO A.5.15)
  was correctly returned `unrelated` — proving it discriminates rather than keyword-matching.
- **Status: Verified.**

## M09-03 — Compliance Gap & Drift Analyzer (P1) → **Verified**
- **SRS criterion:** "(a) Identify gaps where an existing control satisfies Framework A but misses
  nuances of Framework B, and (b) flag compliance drift when Red Team exploits succeed."
- **Implementation:** `grc/app/modules/compliance/{service.py::gap_analysis, drift.py}` — a reviewable
  CWE→clause table drives drift; approved overlapping/partial mappings drive nuance gaps.
- **What was missing:** a live demonstration with real mappings + a real finding.
- **Blocker type:** none (deterministic).
- **Evidence (`M09-03-gap-and-drift.json`):**
  - **(a) nuance gap:** an approved **overlapping** mapping ISO-27001 A.5.15 ↔ NIST-800-53 AC-3 (with a
    distinct reviewer approving, not the author) produced a nuance gap flagging **AC-3** as
    "satisfied_elsewhere: ISO-27001 A.5.15" with a `what_differs` note.
  - **(b) drift:** a verified **CWE-639** Red finding on db01 (an ISO-27001 asset) flagged **ISO-27001
    A.5.15** as drift — recorded `implemented` but contradicted by the unfixed finding.
- **Status: Verified** — both acceptance clauses demonstrated live.

## M10-02 — AI-Assisted Dependency, SPOF & STRIDE Modeler (P1) → **Verified**
- **SRS criterion:** "Analyze asset architecture graphs to flag Single Points of Failure (SPOFs) and
  classify threats using STRIDE categories." (The acceptance text is deterministic analysis; the
  "AI-Assisted" name refers to an optional suggestion feature.)
- **Implementation:** `risk_engine/threat_model.py::build` (asset-type STRIDE table + dependency graph)
  and `risk_engine/spof.py` (transitive dependents + articulation points). A separate `suggest` route
  offers labelled, never-stored AI suggestions beyond the criterion.
- **What was missing:** the row conflated the deterministic criterion with the optional AI-suggest and
  stayed Implemented on "live model output not verified."
- **Blocker type:** none (criterion is deterministic).
- **Evidence (`M10-02-spof-stride.json`):** live `GET /threat-model` over 15 assets, method
  "asset-type STRIDE table and dependency graph", flagged **5 SPOFs** (core-sw01 an articulation point
  with 13 dependents; db01, dc01, flask-lab, fw01) with **STRIDE-classified threats** per asset
  (spoofing, information_disclosure, denial_of_service, …).
- **Status: Verified** — SPOF flagging + STRIDE classification demonstrated live.

---

## M05-02 — Windows & AD Artifact Collector (P0) → **Partial (external)**
- **SRS criterion:** "Capture high-signal Windows Security/Sysmon Event IDs (4624/4625, 4769, 4688,
  WMI/Registry persistence) **without degrading host performance**."
- **Implementation:** `blue/forwarder/Send-BlueEvents.ps1` + `collectors/windows.py` + `receiver.py`,
  unit-tested on synthetic event XML.
- **What is missing:** a run against a **real** Windows event log, plus the host-overhead measurement.
- **Blocker:** genuinely **external** — no Windows host is available or should be modified here.
- **To close it:** run `docs/m05-02-vm-package/` on a disposable Windows VM; tick its evidence
  checklist; attach real normalized events + overhead figures.

## M05-01 — Multi-Vendor Perimeter Collector (P0) → **Implemented (external)**
- **SRS criterion:** "Ingest syslog/API telemetry from at least two network perimeter sources (e.g.,
  FortiGate, Cisco IOS/ASA, or Suricata/pfSense)."
- **Implementation:** `collectors/{fortigate,suricata,receiver}.py` — two vendor parsers over syslog
  UDP/TCP (sender allow-list) + authenticated HTTP, wired into the end-to-end normalize pipeline.
- **What is missing:** ingestion from a **real** perimeter sensor; a Verified promotion on
  self-generated logs would be simulation, which this audit rules out.
- **Blocker:** **external** — no real FortiGate/Suricata/pfSense sensor emitting live telemetry here.
- **To close it:** point the collector at a real appliance, or run a live Suricata sensor on real
  traffic (open-source) + any second vendor feed; capture normalized events. See
  `docs/m05-telemetry-vm-package/`.

## M05-03 — Linux Host & Auditd Collector (P0) → **Implemented (external)**
- **SRS criterion:** "Capture Linux auth.log, syslog, and auditd events (sudo escalation,
  cron/systemd persistence, abnormal outbound sockets)."
- **Implementation:** `collectors/linux.py` — auth.log (sshd/sudo), syslog (cron/arpwatch) and auditd
  (SOCKADDR decoded v4/v6, records grouped by serial) parsers, unit-tested on real record format.
- **What is missing:** capture of **real** auditd events from a live Linux host.
- **Blocker:** **external — probed, not assumed.** A privileged Debian container showed the Docker
  Desktop/WSL2 kernel exposes **no Linux audit subsystem** (`auditctl -s` → "Operation not
  permitted"; no audit sysctl; `M05-03-auditd-env-probe.txt`). A real Linux VM/host with CONFIG_AUDIT
  + auditd is required.
- **To close it:** run `docs/m05-telemetry-vm-package/` on a Linux VM with auditd; capture real
  auth.log/syslog/auditd events through the collector.

---

## Summary table

| Req | Criterion focus | Before | After | Blocker |
|-----|-----------------|--------|-------|---------|
| M06-04 | MITRE+asset RAG briefs | Implemented | **Verified** | — (live Ollama) |
| M09-02 | rationale + clause evidence | Implemented | **Verified** | — (live Ollama) |
| M09-03 | nuance gap + drift | Implemented | **Verified** | — (deterministic) |
| M10-02 | SPOF + STRIDE | Implemented | **Verified** | — (deterministic) |
| M05-01 | ≥2 perimeter sources | Implemented | Implemented | external: real sensor |
| M05-02 | Windows/Sysmon capture | Partial | Partial | external: Windows VM |
| M05-03 | auth.log/syslog/auditd | Implemented | Implemented | external: Linux VM w/ auditd |

## Actions that genuinely require the user
1. **M05-02** — run `docs/m05-02-vm-package/` on a disposable Windows VM (admin rights).
2. **M05-03** — run `docs/m05-telemetry-vm-package/` (Linux part) on a Linux VM/host with auditd.
3. **M05-01** — provide a real perimeter sensor feed (a live Suricata sensor is enough) and run the
   `docs/m05-telemetry-vm-package/` (perimeter part).

Nothing else is blocked; every other mandatory requirement is Verified.
