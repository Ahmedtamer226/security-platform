"""Linux host collectors (M05-03): ``auth.log``, ``syslog`` and ``auditd``.

* ``auth.log`` - sshd logons and ``sudo`` (privilege escalation, T1548.003)
* ``syslog``   - ``CRON`` jobs and ``arpwatch`` MAC changes (ARP spoofing, T1557.002)
* ``auditd``   - rules tagged with ``-k`` keys; we read ``cron_persist``,
  ``systemd_persist`` (T1053.003 / T1543.002) and ``outbound_conn`` (abnormal sockets)

Classic syslog lines have no year, so the caller passes it (default: the current one).
Suggested auditd rules (``/etc/audit/rules.d/blue.rules``)::

    -w /etc/cron.d/ -p wa -k cron_persist
    -w /var/spool/cron/ -p wa -k cron_persist
    -w /etc/systemd/system/ -p wa -k systemd_persist
    -a always,exit -F arch=b64 -S connect -F success=1 -k outbound_conn
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from blue_team.collectors.kv import parse_kv
from blue_team.events import Category, NormalizedEvent, SourceType, make_event_id

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:.*USER=(?P<as>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
_CRON = re.compile(r"\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)")
_ARP = re.compile(
    r"(?P<kind>changed ethernet address|flip flop|new station)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+"
    r"(?P<mac>[0-9a-f:]{17})(?:\s+\((?P<old>[0-9a-f:]{17})\))?"
)
_AUDIT_TS = re.compile(r"msg=audit\((?P<ts>\d+\.\d+):\d+\)")


def _syslog_header(line: str, year: int) -> tuple[datetime, str, str, str] | None:
    m = _ISO_SYSLOG_RE.match(line)
    if m:
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
        return ts, m["host"], m["prog"], m["msg"]
    m = _SYSLOG_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    return ts.replace(tzinfo=UTC), m["host"], m["prog"], m["msg"]


def _base(source: SourceType, line: str, ts: datetime, host: str, **kw) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=make_event_id(source.value, line),
        timestamp_utc=ts,
        source_type=source,
        host_id=host.lower(),
        raw_log=line,
        **kw,
    )


def parse_auth(line: str, year: int | None = None) -> NormalizedEvent | None:
    line = line.rstrip("\n")
    hdr = _syslog_header(line, year or datetime.now(UTC).year)
    if hdr is None:
        return None
    ts, host, prog, msg = hdr
    if prog == "sshd":
        if m := _SSH_FAIL.search(msg):
            return _base(SourceType.LINUX_AUTH, line, ts, host, category=Category.AUTHENTICATION,
                         event_code="sshd_failed", action="logon_failure", outcome="failure",
                         user=m["user"].lower(), src_ip=m["ip"], process="sshd", mitre_hint="T1110")
        if m := _SSH_OK.search(msg):
            return _base(SourceType.LINUX_AUTH, line, ts, host, category=Category.AUTHENTICATION,
                         event_code="sshd_accepted", action="logon_success", outcome="success",
                         user=m["user"].lower(), src_ip=m["ip"], process="sshd")
        return None
    if prog == "sudo" and (m := _SUDO.match(msg)):
        return _base(SourceType.LINUX_AUTH, line, ts, host, category=Category.PROCESS,
                     event_code="sudo", action="sudo_command", outcome="success",
                     user=m["user"].lower(), target_user=m["as"].lower(),
                     process=m["cmd"].strip(), mitre_hint="T1548.003")
    return None


def parse_syslog(line: str, year: int | None = None) -> NormalizedEvent | None:
    line = line.rstrip("\n")
    hdr = _syslog_header(line, year or datetime.now(UTC).year)
    if hdr is None:
        return None
    ts, host, prog, msg = hdr
    if prog == "CRON" and (m := _CRON.search(msg)):
        return _base(SourceType.LINUX_SYSLOG, line, ts, host, category=Category.PROCESS,
                     event_code="cron_run", action="cron_run", outcome="success",
                     user=m["user"].lower(), process=m["cmd"])
    if prog == "arpwatch" and (m := _ARP.search(msg)):
        return _base(SourceType.LINUX_SYSLOG, line, ts, host, category=Category.NETWORK,
                     event_code="arpwatch_" + m["kind"].replace(" ", "_"), action="arp_change",
                     outcome="unknown", src_ip=m["ip"], src_mac=m["mac"],
                     process=m["old"] or None)
    return None


def parse_auditd(line: str, host: str = "linux-host") -> NormalizedEvent | None:
    line = line.rstrip("\n")
    if not line.startswith("type="):
        return None
    ts_m = _AUDIT_TS.search(line)
    if not ts_m:
        return None
    kv = parse_kv(line)
    key = kv.get("key")
    if key in (None, "(null)"):
        return None
    ts = datetime.fromtimestamp(float(ts_m["ts"]), tz=UTC)
    hostname = kv.get("node", host)
    common = dict(event_code=f"auditd_{key}", user=kv.get("auid_name") or kv.get("uid"),
                  process=kv.get("exe") or kv.get("comm"), outcome="success" if kv.get("success", "yes") == "yes" else "failure")
    if key == "cron_persist":
        return _base(SourceType.LINUX_AUDITD, line, ts, hostname, category=Category.PERSISTENCE,
                     action="cron_modified", mitre_hint="T1053.003", **common)
    if key == "systemd_persist":
        return _base(SourceType.LINUX_AUDITD, line, ts, hostname, category=Category.PERSISTENCE,
                     action="systemd_unit_modified", mitre_hint="T1543.002", **common)
    if key == "outbound_conn":
        return _base(SourceType.LINUX_AUDITD, line, ts, hostname, category=Category.NETWORK,
                     action="outbound_connect", dst_ip=kv.get("daddr"),
                     dst_port=int(kv["dport"]) if kv.get("dport", "").isdigit() else None, **common)
    return None
