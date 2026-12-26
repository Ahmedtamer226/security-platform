# Final Handover — Integrated Red · Blue · GRC Security Platform

**Date:** 2026-12-26 · **Branch:** `p2/chain-links` · **Authoritative status:** `docs/srs-compliance-matrix.md`

This is the single-page handover: exact verified counts, what remains and why, test results,
and how to reproduce everything. Nothing here is claimed above its evidence.

---

## 1. Status — mandatory core M01–M12 (51 requirements)

**48 Verified · 2 Implemented · 0 Integrated · 1 Partial.**

| Subsystem | Verified / total | Non-Verified rows |
|-----------|------------------|-------------------|
| Shared context + Cross-course API (M01) | **6 / 6** | — |
| Red / CNC 418 (M02–M04) | **13 / 13** | — |
| Blue / CNC 411 (M05–M07) | **10 / 13** | M05-01, M05-03 (Impl.); M05-02 (**Partial**) |
| GRC / CNC 419 (M08–M12) | **19 / 19** | — |

Verified this session (seeded-stack campaigns + closure audit, all 2026-12-26):
M01-01, M01-02, M01-04, M01-06, M06-02, M06-03, **M06-04**, M07-01, M08-01, M08-04, **M09-02**,
**M09-03**, M09-04, **M10-02**, M10-03, **M10-04**.

## 2. Remaining requirements and their external blockers

The only non-Verified rows are the **three M05 telemetry-capture requirements** — each blocked by a
real hardware/OS dependency, not missing code. All other mandatory rows are Verified.

| Row | Status | Blocker (probed, not assumed) | How to close it |
|-----|--------|-------------------------------|------------------|
| **M05-02** | Partial | Windows forwarder never run against a real event log | Run `docs/m05-02-vm-package/` on a disposable Windows VM |
| **M05-01** | Implemented | No real perimeter sensor emitting live telemetry here | Point the collector at a real FortiGate/Suricata/pfSense sensor — `docs/m05-telemetry-vm-package/` (Part B) |
| **M05-03** | Implemented | WSL2 kernel has **no audit subsystem** (`auditctl` → Operation not permitted) | Run `docs/m05-telemetry-vm-package/` (Part A) on a Linux VM with auditd |

The closure audit (2026-12-26) completed M06-04, M09-02, M09-03 and M10-02 to Verified on the live
application path — see `docs/capstone/closure-report-remaining-7.md` and
`docs/evidence/closure-2026-12-26/`.

## 3. Test results (last run, 2026-12-26)

| Suite | Result |
|-------|--------|
| Red | 2981 passed, 1 skipped |
| Blue | 160 passed (incl. the new SOAR label regression test) |
| Frontend | typecheck clean, 124 passed, production build OK |
| Blue–GRC end-to-end | 18/18 in fresh throwaway containers |
| Live PoC replay (M07-04) | vulnerable / patched / scope-refused all correct |
| Live LLM application paths | Red `source=llm`, Blue triage 10/10, GRC `rag.ask`/`policy.generate` |

## 4. What was done this pass (2026-12-26 autonomous work)
1. **SOAR label investigation + regression test.** The "label host vs command IP" nit is **not a
   defect** — the label shows the asset hostname while the driver resolves it to the same asset's
   IP. Locked in by `blue/tests/unit/test_soar.py::test_isolate_host_label_shows_hostname_but_rule_targets_the_same_assets_ip`.
2. **M10-04 validated with a REAL executed containment** (not simulated): CISO-approved
   `isolate_host` on dc01 ran lab_proxy to `executed`, the nginx lab-proxy applied the rule, and GRC
   dropped dc01 residual **20 → 10**. Evidence `docs/evidence/populated-stack-2026-12-26/08-,10-`.
3. **Live-verified and promoted** M01-02 (API-01 p95 52 ms), M06-02/M06-03 (SHAP Alert Triage),
   M08-04 (AI governance registry), M09-04 (traceability graph) with GUI evidence.
4. **Capstone deliverables** drafted in `docs/capstone/` (team report with architecture diagram +
   division-of-work table, three per-course reports, index).
5. **M05-02 Windows VM test package** built in `docs/m05-02-vm-package/` (Sysmon config, setup
   script, scenario matrix, overhead script, evidence checklist). No VM result claimed.
6. **Final SRS closure audit** of the 7 remaining rows against their exact SRS criteria. Completed
   **M06-04, M09-02, M09-03, M10-02 → Verified** on the live application path (disposable GRC + a
   throwaway Ollama reading secplat's models read-only; secplat untouched). Confirmed M05-01/02/03 are
   genuine external blockers (M05-03's auditd probed: WSL2 has no audit subsystem). Added
   `docs/capstone/closure-report-remaining-7.md`, `docs/m05-telemetry-vm-package/`,
   `docs/evidence/closure-2026-12-26/`.
7. **Matrix + reports + handover reconciled** to **48/2/0/1** with consistency checks passing.

## 5. Reproduction instructions

### 5.1 Run the integrated stack (the real one)
```powershell
docker compose up -d           # grc, blue, red, frontend, ollama, lab-*
# frontend: http://localhost:<frontend-port>  (see docker-compose.yml)
```

### 5.2 Run the test suites
```powershell
# Red
red\.venv\Scripts\python.exe -m pytest red\tests -q
# Blue
blue\.venv\Scripts\python.exe -m pytest blue\tests -q
# Frontend
cd frontend; npm run typecheck; npm test; npm run build
```

### 5.3 Reproduce the seeded-stack GUI acceptance (disposable, never touches `secplat-*`)
The recipe is recorded in memory (`disposable-acceptance-stack`) and
`docs/populated-stack-acceptance-2026-12-26.md`: a separate Compose project `secplat-iso` on shifted
loopback ports (frontend 18090 / grc 18001 / red 18002 / blue 18003), own networks and volumes,
integrated mode, LLM disabled. Seed role accounts (ciso1/analyst1/redop1 + admin), 15 assets, 7
frameworks and an active exercise; Blue auto-produces incidents. To reproduce the **M10-04 executed
containment**, remove `lab_proxy` from `dry_run_drivers` in the iso Blue config, `chown -R 10011:10011
/var/lib/blue` on the fresh volume (+ `chmod 644` the rule file so the proxy can read it), post a
verified finding on an asset, then approve its incident as CISO — GRC drops that asset's residual.
Tear down with `docker compose -p secplat-iso down -v` and confirm `secplat-*` is untouched.

## 6. Important constraints carried through this work
- The live `secplat-*` stack and its data were **never touched**; all acceptance ran in disposable
  `secplat-iso`, torn down afterward (verified: 10 `secplat-*` containers intact, 7 volumes present).
- No git operation was performed — **nothing staged, committed, pushed, merged, reset or discarded.**
  All changes are in the working tree for review.
- **M05-02 remains Partial**; no Windows VM result is claimed.

## 7. Key documents
- Status: `docs/srs-compliance-matrix.md`
- Capstone: `docs/capstone/` (team + 3 per-course reports + `closure-report-remaining-7.md`)
- Closure audit evidence: `docs/evidence/closure-2026-12-26/`
- Acceptance + screenshots: `docs/populated-stack-acceptance-2026-12-26.md`, `docs/evidence/populated-stack-2026-12-26/`
- M05-02 package: `docs/m05-02-vm-package/`; M05-01/M05-03 package: `docs/m05-telemetry-vm-package/`
- LLM verification: `docs/llm-application-verification-report.md`
- ADRs: `docs/adr/`
