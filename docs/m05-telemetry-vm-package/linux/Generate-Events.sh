#!/usr/bin/env bash
# M05-03: generate REAL Linux events that the Blue collector captures.
# Run on a DISPOSABLE Linux VM with auditd loaded (see ../README.md). Snapshot first.
set -u
echo "== M05-03 real event generator =="

# auth.log: sudo escalation (T1548.003) + a failed sshd-style auth
echo "[auth.log] sudo escalation"
sudo -k; sudo whoami >/dev/null 2>&1 || true        # a real sudo -> auth.log sudo entry
logger -p authpriv.notice -t sshd "Failed password for invalid user m05test from 203.0.113.9 port 4444 ssh2"

# syslog: a real CRON job + an arpwatch-style MAC change
echo "[syslog] cron + arpwatch"
echo '* * * * * root /bin/true' | sudo tee /etc/cron.d/m05test >/dev/null   # cron_persist (auditd) + CRON (syslog)
logger -t arpwatch "changed ethernet address 10.0.0.5 00:11:22:33:44:55 (was 00:aa:bb:cc:dd:ee)"

# systemd persistence (T1543.002) -> systemd_persist (auditd)
echo "[auditd] systemd unit write"
sudo tee /etc/systemd/system/m05test.service >/dev/null <<EOF
[Unit]
Description=m05 test
[Service]
ExecStart=/bin/true
EOF

# abnormal outbound socket -> outbound_conn (auditd, syscall connect)
echo "[auditd] outbound connection"
getent hosts example.com >/dev/null 2>&1 || true
timeout 3 bash -c 'exec 3<>/dev/tcp/93.184.216.34/443' 2>/dev/null || true   # real connect() syscall

sleep 2
echo "== done. Now collect logs and run: python -m blue_team.cli run --logs /tmp/m05logs =="

# ---- cleanup (restore the disposable VM) ----
cleanup() {
  sudo rm -f /etc/cron.d/m05test /etc/systemd/system/m05test.service
}
if [ "${1:-}" = "--cleanup" ]; then cleanup; echo "cleaned up"; fi
