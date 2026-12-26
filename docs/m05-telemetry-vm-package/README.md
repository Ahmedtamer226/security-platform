# M05 telemetry VM package — M05-01 (perimeter) & M05-03 (Linux/auditd)

Everything needed to take **M05-01** and **M05-03** from Implemented to Verified once a real sensor /
Linux host is available. **No result is claimed here** — this is the ready-to-run package. It is the
sibling of `docs/m05-02-vm-package/` (Windows).

## Why these are still Implemented (external blockers, probed)
- **M05-01** needs ingestion from a **real** perimeter sensor (FortiGate/Cisco/Suricata/pfSense).
  The two vendor parsers (FortiGate + Suricata) and the end-to-end normalize pipeline are complete and
  unit-tested; a Verified promotion on self-generated logs would be simulation.
- **M05-03** needs **real auditd** events. Probed on 2026-12-26: a privileged Debian container showed
  the Docker Desktop/WSL2 kernel exposes no Linux audit subsystem (`auditctl -s` → "Operation not
  permitted"), so real auditd cannot be produced in this environment. A real Linux VM/host with
  `CONFIG_AUDIT` + auditd is required (`../evidence/closure-2026-12-26/M05-03-auditd-env-probe.txt`).

## How the collector ingests (shared by both)
The normalizer dispatches by **filename** (`blue/src/blue_team/normalizer.py`): `fortigate.log`,
`suricata_eve.json`, `auth.log`, `syslog`, `audit.log`. Drop the real logs into one directory and run:
```bash
python -m blue_team.cli run --logs /path/to/logdir     # prints the ingest report + incidents
```
Pass criterion: each real event appears in the ingest report with the right source/`event_id`, and the
normalized fields match what the device/host actually recorded (not a synthesized value).

---

## Part A — M05-03, Linux host (auth.log / syslog / auditd)
Run on a **disposable Linux VM** (systemd + auditd), not a container and not the user's host.
1. Install + enable auditd and load the rules:
   ```bash
   sudo apt-get update && sudo apt-get install -y auditd
   sudo cp linux/blue.rules /etc/audit/rules.d/blue.rules
   sudo augenrules --load && sudo auditctl -l      # expect the cron_persist / socket rules listed
   ```
2. Generate **real** events (one action per target behaviour):
   ```bash
   sudo bash linux/Generate-Events.sh
   ```
3. Collect the real logs and ingest:
   ```bash
   mkdir -p /tmp/m05logs
   sudo cp /var/log/auth.log /var/log/syslog /tmp/m05logs/
   sudo ausearch --start recent --format raw > /tmp/m05logs/audit.log   # or cp /var/log/audit/audit.log
   python -m blue_team.cli run --logs /tmp/m05logs
   ```
4. Confirm: sudo escalation (T1548.003) from auth.log, CRON persistence + arpwatch from syslog, and
   auditd cron_persist / abnormal-socket events — all appear as normalized events.

## Part B — M05-01, perimeter (≥2 sources)
Run on a **disposable sensor VM**. Suricata is open-source and fully real; a second vendor feed
(FortiGate syslog from a real/eval appliance, or a second open sensor) completes "at least two".
1. **Suricata (real source #1):**
   ```bash
   sudo apt-get install -y suricata
   sudo suricata -i eth0 -l /var/log/suricata &     # or replay a real pcap: -r sample.pcap
   # generate/replay real traffic that trips rules (e.g. a port scan, a known-bad URL)
   cp /var/log/suricata/eve.json /tmp/m05logs/suricata_eve.json
   ```
2. **Second source** (real FortiGate/pfSense syslog): point it at the Blue syslog receiver
   (allow-list the sender), or export a real log to `/tmp/m05logs/fortigate.log`.
3. Ingest and confirm both sources normalize:
   ```bash
   python -m blue_team.cli run --logs /tmp/m05logs    # expect events tagged fortigate AND suricata
   ```

## Evidence checklist (tick only on real capture)
- [ ] **M05-03** VM is a real Linux host with auditd running (`auditctl -s` shows `enabled 1`)
- [ ] auth.log: real `sudo` escalation event normalized (T1548.003)
- [ ] syslog: real CRON job + arpwatch MAC-change event normalized
- [ ] auditd: real `cron_persist` and abnormal-socket events normalized (SOCKADDR decoded)
- [ ] **M05-01** Suricata is a real running sensor; `suricata_eve.json` came from real traffic
- [ ] M05-01 a **second** real vendor source normalized in the same run
- [ ] ingest report shows the right source + event_id per event; fields match the raw log
- [ ] attach: ingest-report JSON, sample normalized events, `auditctl -s`/`-l` output
- [ ] all ticked → set M05-01 and M05-03 to **Verified** in `docs/srs-compliance-matrix.md`

## Safety
Disposable VMs only, reaching only an **isolated** Blue instance — never the user's own machine and
never production Blue. Snapshot first; `Generate-Events.sh` includes a cleanup block.
