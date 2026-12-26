# Capstone Deliverables — Integrated Red · Blue · GRC Security Platform

**Courses:** CNC 418 (Red) · CNC 411 (Blue) · CNC 419 (GRC)
**SRS baseline:** v2.0 — Dr. Muhammad Hataba, Fall 2026
**Date:** 2026-12-26

| Deliverable | File |
|-------------|------|
| **Team report** (architecture diagram, integration contracts, division-of-work table, verification approach, evidence index, limitations) | [`team-report.md`](team-report.md) |
| **Individual report — CNC 418 Red** | [`report-418-red.md`](report-418-red.md) |
| **Individual report — CNC 411 Blue** | [`report-411-blue.md`](report-411-blue.md) |
| **Individual report — CNC 419 GRC** | [`report-419-grc.md`](report-419-grc.md) |
| **Authoritative requirement status** | [`../srs-compliance-matrix.md`](../srs-compliance-matrix.md) |
| **Populated-stack GUI acceptance + screenshots** | [`../populated-stack-acceptance-2026-12-26.md`](../populated-stack-acceptance-2026-12-26.md), [`../evidence/populated-stack-2026-12-26/`](../evidence/populated-stack-2026-12-26/) |
| **M05-02 Windows VM test package** (prepared; not yet run) | [`../m05-02-windows-vm-test-procedure.md`](../m05-02-windows-vm-test-procedure.md) |
| **Final handover** | [`../handover.md`](../handover.md) |

## Status at a glance

**Mandatory core M01–M12 (51): 48 Verified · 2 Implemented · 0 Integrated · 1 Partial.**

| Subsystem | Verified / total |
|-----------|------------------|
| Shared context + Cross-course API (M01) | 6 / 6 |
| Red / 418 (M02–M04) | 13 / 13 |
| Blue / 411 (M05–M07) | 10 / 13 |
| GRC / 419 (M08–M12) | 19 / 19 |

The 3 non-Verified rows are all M05 telemetry-capture requirements, each blocked by a real
hardware/OS dependency (Windows VM, real perimeter sensor, Linux host with an audit subsystem), not by
missing implementation. See `closure-report-remaining-7.md`.

## Converting to PDF (for submission)

These are Markdown source documents. To produce the graded 8–10pp PDFs, render with any Markdown→PDF
tool, e.g. (the Mermaid diagram in `team-report.md` renders with `--pdf-engine`-compatible tooling or
a Mermaid-aware renderer):

```powershell
pandoc docs/capstone/team-report.md -o team-report.pdf
```

## Not produced here
- **Demo videos (3 × 3–5 min):** require screen-recording/narration and cannot be generated from the
  repository; record against the running stack using the workflows in the acceptance report.
- **Business Model Canvas** (Milestone-1 artifact): not implemented.
