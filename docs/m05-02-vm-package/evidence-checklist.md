# M05-02 — Evidence checklist (fill in when the VM test is run)

> **Do not tick any box until the real VM test produces the evidence.** This file is the
> record a grader reads to move M05-02 from **Partial** to **Verified**. Leaving it unticked
> is the honest state until a real Windows VM test has run.

## Environment
- [ ] VM provisioned (OS + build): `____________________`  (2 vCPU / 4 GB min)
- [ ] VM is **disposable** (snapshot taken before the test): snapshot id `__________`
- [ ] VM reaches only the **isolated** Blue instance's ingest port (not production Blue)
- [ ] Isolated Blue instance host:port `____________________`, disposable `BLUE_INGEST_TOKEN` set

## Setup (Setup-WindowsAudit.ps1)
- [ ] Audit subcategories enabled and verified (`auditpol /get /category:*` output saved)
- [ ] Command-line capture in 4688 enabled
- [ ] Sysmon installed with `sysmon-config.xml`; service running; channel enabled
- [ ] `Setup-WindowsAudit.ps1` printed **Setup PASS**  (attach console output)

## Forwarder
- [ ] `Send-BlueEvents.ps1 -Url http://<isolated-blue>:<port>` started
- [ ] Bookmark file created at `%ProgramData%\blue-forwarder\bookmarks.json`

## Scenarios (one tick per event ID actually received by Blue)
| ID | Received by Blue? | Normalized fields match the log? |
|----|-------------------|----------------------------------|
| Security 4624 | [ ] | [ ] |
| Security 4625 (T1110) | [ ] | [ ] |
| Security 4768 | [ ] | [ ] |
| Security 4769 | [ ] | [ ] |
| Security 4688 (+cmdline) | [ ] | [ ] |
| Security 4698 | [ ] | [ ] |
| Security 4720 | [ ] | [ ] |
| Security 4732 | [ ] | [ ] |
| Sysmon 1 | [ ] | [ ] |
| Sysmon 3 | [ ] | [ ] |
| Sysmon 13 | [ ] | [ ] |
| Sysmon 19 (T1546.003) | [ ] | [ ] |
| Sysmon 20 (T1546.003) | [ ] | [ ] |
| Sysmon 21 (T1546.003) | [ ] | [ ] |

## Resilience
- [ ] Forwarder stopped mid-stream; Security log cleared/rolled over; forwarder restarted
- [ ] "bookmark not found, reading from the oldest record" warning observed
- [ ] Blue did **not** duplicate already-ingested events (re-ingest opens nothing new)

## Overhead (Measure-ForwarderOverhead.ps1)
- [ ] Agreed budget recorded **before** the run: CPU avg ≤ `___%`, WS avg ≤ `___ MB`
- [ ] Measured: CPU avg `____%` / peak `____%`; WS avg `____ MB` / peak `____ MB`
- [ ] Budget verdict: CPU `____`  WS `____`  (attach script output)

## Artifacts to attach
- [ ] `Setup-WindowsAudit.ps1` console output
- [ ] Sample normalized events from Blue's ingest log (one per ID)
- [ ] `Measure-ForwarderOverhead.ps1` output
- [ ] Short screen recording or screenshots of events arriving in Blue

## Final
- [ ] All boxes above ticked → update `docs/srs-compliance-matrix.md` M05-02 to **Verified**
      with links to this completed checklist and the attached artifacts.
- [ ] Until then, M05-02 stays **Partial** (no VM result is claimed).
