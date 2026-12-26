# M05-02 Windows VM test package

Everything needed to take **M05-02 (Windows & AD Artifact Collector)** from **Partial** to
**Verified** once a disposable Windows VM with admin rights is available. **No VM test result is
claimed here** — this is the ready-to-run package, not a completed test.

## Why M05-02 is still Partial
The forwarder (`blue/forwarder/Send-BlueEvents.ps1`), the collector
(`blue/src/blue_team/collectors/windows.py`) and the ingest receiver (`receiver.py`) are
implemented and unit-tested against synthetic event XML, but have **never run against a real
Windows Security/Sysmon log**. That live run is the one remaining external action. This session's
environment cannot provision a VM (no admin/Hyper-V, no VirtualBox; WSL is Linux and has no Windows
event log; the host is the user's own non-disposable machine). See
`../m05-02-windows-vm-test-procedure.md` for the full environment check.

## Contents
| File | What it is |
|------|------------|
| `sysmon-config.xml` | Sysmon config emitting exactly the IDs Blue consumes (1/3/13/19/20/21) |
| `Setup-WindowsAudit.ps1` | Elevated setup: audit subcategories + Sysmon install + PASS/FAIL verify |
| `test-scenarios.md` | Action → event ID → normalized event → MITRE, with concrete commands + cleanup |
| `Measure-ForwarderOverhead.ps1` | Samples forwarder CPU/working-set vs an agreed budget |
| `evidence-checklist.md` | The record a grader reads; tick only on real evidence |
| `../m05-02-windows-vm-test-procedure.md` | Narrative procedure + environment blocker |

## Run order (on the disposable VM, elevated)
1. Download Sysinternals `sysmon64.exe` onto the VM (next to this folder).
2. `./Setup-WindowsAudit.ps1 -SysmonExe ./sysmon64.exe -SysmonConfig ./sysmon-config.xml` → **Setup PASS**.
3. Start the forwarder against the **isolated** Blue instance:
   ```powershell
   $env:BLUE_INGEST_TOKEN = '<disposable test token>'
   & 'path\to\blue\forwarder\Send-BlueEvents.ps1' -Url http://<isolated-blue-host>:<port>
   ```
4. Work through `test-scenarios.md` (one action per event ID); confirm each arrives at Blue's
   `/api/v1/blue/events` with the right `event_id` and matching fields.
5. Run the resilience step (stop/clear/restart; no duplicates) and
   `Measure-ForwarderOverhead.ps1` against the budget the team agreed in advance.
6. Fill in `evidence-checklist.md`; if every box ticks, update the compliance matrix M05-02 to
   **Verified** with links to the completed checklist and artifacts.

## Safety
Run only on a **disposable** VM reaching only an **isolated** Blue instance — never the user's own
machine and never production Blue. Take a VM snapshot first; the scenario file includes a cleanup
block that removes the test user, scheduled task, Run key and WMI subscription.
