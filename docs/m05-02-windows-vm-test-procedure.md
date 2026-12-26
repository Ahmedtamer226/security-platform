# M05-02 — Windows Event Forwarder: VM test procedure and current blocker

> **Complete, ready-to-run test package:** `docs/m05-02-vm-package/` — concrete `sysmon-config.xml`,
> an elevated `Setup-WindowsAudit.ps1` (audit policy + Sysmon install + PASS/FAIL verify), a
> `test-scenarios.md` action→event→MITRE matrix with runnable commands and cleanup, an
> `Measure-ForwarderOverhead.ps1` CPU/memory sampler, and an `evidence-checklist.md`. This document
> is the narrative procedure and the environment-blocker record. **No VM result is claimed.**

## What exists today (code + unit tests, already in the repo)

- `blue/forwarder/Send-BlueEvents.ps1` — the real PowerShell forwarder. Reads the
  `Security` and `Microsoft-Windows-Sysmon/Operational` channels for the high-signal
  event IDs (`4624,4625,4768,4769,4688,4698,4720,4732` / `1,3,13,19,20,21`, kept in
  step with `blue_team/collectors/windows.py`'s `HIGH_SIGNAL` table by a unit test),
  converts each to Blue's line format, and POSTs batches to `/api/v1/blue/events`
  with a bookmark file so an outage delays delivery instead of losing events, and a
  bounded batch size/byte limit.
- `blue/src/blue_team/collectors/windows.py` + `blue/tests/unit/test_windows_forwarder.py`
  — convert synthetic event XML (one fixture per ID) into normalized events and prove
  the channel/ID table matches the script's.
- `blue/src/blue_team/collectors/receiver.py` + `test_receiver.py` — the ingest side
  (`BLUE_INGEST_TOKEN`, rate limits, size limits), exercised with synthetic batches in
  the isolated-stack run (2026-12-25).

None of this has been run against a real Windows Security/Sysmon log. That is the gap.

## This environment cannot provision a Windows VM

Checked before writing this document, not assumed:

- Hyper-V: `Get-WindowsOptionalFeature -FeatureName Microsoft-Hyper-V-All` refuses with
  "the requested operation requires elevation" — this session has no admin rights to
  enable it, and enabling Hyper-V on the user's own machine without being asked is out
  of scope regardless.
- No VirtualBox (`VBoxManage` not on PATH).
- WSL is present (`Ubuntu`, `docker-desktop`) but WSL distributions are Linux — they have
  no Windows Security/Sysmon event log to read, so they cannot stand in for this test.
- The host itself is a real Windows machine (this session's own), but its Security log
  and audit policy are the user's actual, persistent system configuration, not a
  disposable environment. Installing Sysmon or changing audit policy on it to run this
  test would be a real, hard-to-reverse system change to the user's own machine, which
  the authorization's own safety boundary reserves disposable environments for. This was
  not attempted.

**External action needed:** a disposable Windows VM (Hyper-V/VirtualBox/cloud) with
admin rights to configure audit policy and install Sysmon, or remote access to an
already-prepared one. Nothing here can be substituted for it, and nothing was
fabricated in its place.

## The procedure to run once a VM is available

1. **Provision.** Windows 10/11 or Server, 2 vCPU / 4 GB RAM is enough. No network
   access beyond reaching the isolated Blue instance's `BLUE_INGEST_PORT`.
2. **Audit policy** (elevated `auditpol`, or Local Security Policy):
   ```
   auditpol /set /subcategory:"Logon"                /success:enable /failure:enable
   auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
   auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
   auditpol /set /subcategory:"Process Creation"      /success:enable
   auditpol /set /subcategory:"Security Group Management" /success:enable
   auditpol /set /subcategory:"User Account Management"   /success:enable
   ```
   Verify with `auditpol /get /category:*` that each subcategory above shows the
   expected setting (a cleared or misconfigured policy is the single most common cause
   of a "normal" VM producing none of the target event IDs).
3. **Sysmon.** Install Microsoft Sysinternals Sysmon with a config enabling event IDs
   1 (process create), 3 (network connect), 13 (registry value set), 19/20/21
   (WMI event filter/consumer/binding — the persistence techniques M05-02 names).
4. **Point the forwarder at an isolated Blue instance** (never the user's real one):
   ```powershell
   $env:BLUE_INGEST_TOKEN = '<disposable test token>'
   .\Send-BlueEvents.ps1 -Url http://<isolated-blue-host>:18003
   ```
5. **Generate real events**, one action per target ID:
   - 4624/4625: log on/off locally, then one deliberate bad-password attempt.
   - 4768/4769: `klist purge` then any domain-authenticated action (needs a domain
     controller in the VM's lab, or a second VM acting as one).
   - 4688: run any process from a command prompt.
   - 4698/4720/4732: create a scheduled task, create a local user, add it to a group.
   - Sysmon 1/3: run a process that opens a TCP connection (`curl`, `Test-NetConnection`).
   - Sysmon 13/19/20/21: write a `Run` registry value; register a WMI event
     subscription (`Register-WmiEvent` or a deliberately crafted `__EventFilter` /
     `CommandLineEventConsumer` / `__FilterToConsumerBinding` triple, mirroring the
     persistence technique the SRS names).
6. **Confirm delivery**: each event appears in Blue's `/api/v1/blue/events` ingest log
   with the right `event_id`, and the normalized record's fields match what the
   Security/Sysmon log actually recorded (timestamp, user, process, registry/WMI path).
7. **Interruption and Event Log recreation.** Stop the forwarder mid-stream, clear the
   Security log (`wevtutil cl Security`) or let it roll over, restart the forwarder:
   confirm it logs the "bookmark not found, reading from the oldest record" warning
   (already implemented, see the script's docstring) and that Blue does not duplicate
   the events it already has (the same `test_reingest_after_restart_opens_nothing_new`
   guarantee already proven for log-file ingestion, generalized).
8. **Overhead budget.** Before/after CPU and working-set of the forwarder process
   under steady event volume (`Get-Process | Select CPU,WorkingSet`), sampled over a
   fixed window, against a budget the team agrees in advance (the SRS does not state a
   number) — e.g. "<2% average CPU, <50 MB working set on an idle-to-moderate host".
   Record the actual figures either way; a number without an agreed threshold cannot be
   graded Verified.

## Status

**Partial / Blocked**, unchanged from the standing matrix and the 2026-12-25 isolated
run: the forwarder and receiver are implemented and unit-tested; the procedure above is
ready to execute; execution itself needs a resource (a Windows VM with admin rights)
not available in this session's environment.
