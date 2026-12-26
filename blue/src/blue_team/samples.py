"""Synthetic lab log generator with ground truth (A-01: 100% synthetic, no real PII).

One call to :func:`generate_scenario` writes one hour of mixed-OS telemetry for the
synthetic enterprise ``corp.lab``: FortiGate, Suricata, lab proxy, Windows/AD, Linux
auth/syslog/auditd. Benign background traffic is mixed with these attacks:

====  ===========================  ==========  ======================================
ID    Attack                       MITRE       Seen in
====  ===========================  ==========  ======================================
A1    Password spraying vs DC01    T1110.003   Windows 4625
A2    Kerberoasting                T1558.003   Windows 4769 (RC4 0x17)
A3    ARP spoofing of the gateway  T1557.002   arpwatch syslog
A4    DNS tunneling                T1071.004   FortiGate DNS + Suricata DNS
A5    Web exploitation (Red)       T1190       lab proxy (with API-02 headers)
A6    sudo escalation + cron       T1548.003   auth.log + auditd
      persistence + reverse shell  T1053.003
====  ===========================  ==========  ======================================

Every generated line is recorded in the ground truth with its attack ID (or ``None``
for benign), so windows can be labeled for the confusion matrix (M06-05) without a
human. Different seeds change volumes, timings, user names and payloads; ``variant``
changes the attacks themselves (slower spray, different encodings) for the drift test.
"""

from __future__ import annotations

import json
import math
import random
import string
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from blue_team.events import make_event_id

FIXTURE_EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"

# ---- the synthetic enterprise (matches blue/fixtures/api01_assets.json) ----------
DC = ("dc01", "172.22.0.40")
WEB01 = ("web01", "172.22.0.51")
GATEWAY = ("fw-edge", "172.22.0.1")
WORKSTATIONS = [("ws-hr-07", "172.22.0.71"), ("ws-fin-02", "172.22.0.72"),
                ("ws-it-01", "172.22.0.73"), ("ws-ops-04", "172.22.0.74")]
RED_IP = "172.20.0.10"          # Red container on the lab network (STD s.8)
EMPLOYEE_WEB_IPS = [f"172.20.0.{i}" for i in range(50, 56)]
LAB_HOSTS = ["juice-shop.lab", "flask-lab.lab"]
FIRST = ["ahmed", "mona", "omar", "sara", "youssef", "nour", "karim", "laila", "hany", "dina",
         "tarek", "rana", "ziad", "farah", "sherif", "mai", "hossam", "yara", "adel", "salma",
         "khaled", "heba", "amr", "nada", "wael", "reem", "samy", "hala", "fady", "ola"]
SPNS = ["MSSQLSvc/sql01.corp.lab:1433", "HTTP/intranet.corp.lab", "CIFS/files01.corp.lab",
        "MSSQLSvc/sql02.corp.lab:1433", "HTTP/hr-portal.corp.lab", "WSMAN/web01.corp.lab",
        "exchangeMDB/mail01.corp.lab", "FIMService/fim01.corp.lab"]
BENIGN_DOMAINS = ["updates.corp.lab", "intranet.corp.lab", "mail.corp.lab", "files01.corp.lab",
                  "time.corp.lab", "wpad.corp.lab", "crl.corp.lab", "cdn-assets.corp.lab",
                  "teams-relay.corp.lab", "printer-3f.corp.lab"]
BENIGN_PATHS = ["/", "/rest/products/search?q=apple", "/rest/products/search?q=banana",
                "/api/Products/1", "/api/Products/7", "/rest/basket/3", "/assets/public/images/logo.png",
                "/rest/user/whoami", "/api/Quantitys/", "/rest/languages", "/api/health",
                "/chat?msg=hello", "/api/orders/mine"]
SQLI = ["' OR 1=1--", "1' AND SLEEP(5)--", "1 UNION SELECT email,password FROM Users--",
        "admin'--", "1' AND '1'='2"]
XSS = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "javascript:alert(1)",
       "<svg/onload=alert(document.domain)>"]
SSRF = ["http://169.254.169.254/latest/meta-data/", "http://oob-listener.lab:8080/cb-91f2",
        "file:///etc/passwd"]


@dataclass
class Scenario:
    start: datetime
    lines: dict[str, list[str]] = field(default_factory=dict)
    #: event_id (same hash the normalizer computes) -> attack ID or None
    truth: dict[str, str | None] = field(default_factory=dict)
    attacks: list[dict] = field(default_factory=list)

    def add(self, file: str, source: str, line: str, attack: str | None) -> None:
        self.lines.setdefault(file, []).append(line)
        self.truth[make_event_id(source, line)] = attack


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if dt.day < 10 else dt.strftime("%b %d %H:%M:%S")


def _win(sc: Scenario, dt: datetime, eid: int, computer: str, data: dict, attack: str | None,
         channel: str = "Security") -> None:
    rec = {"TimeCreated": _iso(dt), "EventID": eid, "Computer": f"{computer.upper()}.corp.lab",
           "Channel": channel, "EventData": data}
    sc.add("windows_security.jsonl", "windows", json.dumps(rec, sort_keys=True), attack)


def _forti_dns(sc: Scenario, dt: datetime, src: str, qname: str, attack: str | None) -> None:
    line = (f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} devname="fw-edge" devid="FGT60F0000000001" '
            f'logid="1501054802" type="utm" subtype="dns" eventtype="dns-query" level="information" '
            f'srcip={src} dstip=172.22.0.40 dstport=53 proto=17 qname="{qname}" qtype="A" action="pass"')
    sc.add("fortigate.log", "fortigate", line, attack)


def _forti_traffic(sc: Scenario, dt: datetime, src: str, dst: str, port: int, action: str,
                   attack: str | None) -> None:
    service = {53: "DNS", 88: "KERBEROS", 443: "HTTPS", 445: "SMB", 3389: "RDP", 4444: "tcp/4444"}.get(port, f"tcp/{port}")
    line = (f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} devname="fw-edge" devid="FGT60F0000000001" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" srcip={src} '
            f'srcport={random.randint(40000, 60000)} dstip={dst} dstport={port} proto=6 '
            f'action="{action}" service="{service}" policyid=3')
    sc.add("fortigate.log", "fortigate", line, attack)


def _suri(sc: Scenario, dt: datetime, rec: dict, attack: str | None) -> None:
    rec = {"timestamp": dt.strftime("%Y-%m-%dT%H:%M:%S.000000+0000"), "host": "suricata", **rec}
    sc.add("suricata_eve.json", "suricata", json.dumps(rec, sort_keys=True), attack)


def _proxy(sc: Scenario, dt: datetime, src: str, method: str, host: str, path: str, status: int,
           attack: str | None, run_id: str | None = None, stage: str | None = None,
           ua: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") -> None:
    rec = {"ts": _iso(dt), "src_ip": src, "method": method, "host": host, "path": path,
           "status": status, "bytes": random.randint(200, 9000),
           "request_time": round(random.uniform(0.002, 0.09), 3), "user_agent": ua,
           "exercise_run_id": run_id or "", "attack_stage": stage or ""}
    sc.add("lab_proxy_access.json", "lab_proxy", json.dumps(rec, sort_keys=True), attack)


def _auth(sc: Scenario, dt: datetime, host: str, prog: str, msg: str, attack: str | None) -> None:
    sc.add("auth.log", "linux_auth", f"{_syslog_ts(dt)} {host} {prog}[{random.randint(900, 9000)}]: {msg}", attack)


def _syslog(sc: Scenario, dt: datetime, host: str, prog: str, msg: str, attack: str | None) -> None:
    sc.add("syslog", "linux_syslog", f"{_syslog_ts(dt)} {host} {prog}[{random.randint(900, 9000)}]: {msg}", attack)


def _audit(sc: Scenario, dt: datetime, key: str, exe: str, attack: str | None, **extra: str) -> None:
    serial = random.randint(1000, 99999)
    parts = " ".join(f'{k}={v}' for k, v in extra.items())
    line = (f'type=SYSCALL msg=audit({dt.timestamp():.3f}:{serial}): arch=c000003e success=yes '
            f'node=web01 uid=33 auid_name="www-data" comm="{Path(exe).name}" exe="{exe}" {parts} key="{key}"')
    sc.add("audit.log", "linux_auditd", line, attack)


def _rand_label(rng: random.Random, n: int) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


# ---- benign background ------------------------------------------------------------

def _benign(sc: Scenario, rng: random.Random, users: list[str], minutes: int, volume: float) -> None:
    t0 = sc.start
    for _ in range(int(220 * volume)):  # Windows logons, occasional typos
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        host, ip = rng.choice(WORKSTATIONS)
        user = rng.choice(users)
        if rng.random() < 0.08:
            for k in range(rng.randint(1, 3)):
                _win(sc, dt + timedelta(seconds=k * 4), 4625, DC[0],
                     {"TargetUserName": user, "IpAddress": ip, "LogonType": "3", "Status": "0xc000006a"}, None)
        _win(sc, dt + timedelta(seconds=15), 4624, DC[0],
             {"TargetUserName": user, "IpAddress": ip, "LogonType": "3"}, None)
        if rng.random() < 0.35:  # normal AES service ticket
            _win(sc, dt + timedelta(seconds=20), 4769, DC[0],
                 {"TargetUserName": f"{user}@CORP.LAB", "ServiceName": rng.choice(SPNS[:3]),
                  "IpAddress": ip, "TicketEncryptionType": "0x12"}, None)
    for _ in range(int(40 * volume)):  # admin uses RC4 once in a while (legacy app) -> hard negative
        if rng.random() < 0.15:
            dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
            _win(sc, dt, 4769, DC[0], {"TargetUserName": "svc_backup@CORP.LAB", "ServiceName": SPNS[2],
                                       "IpAddress": WORKSTATIONS[2][1], "TicketEncryptionType": "0x17"}, None)
    for _ in range(int(60 * volume)):  # process creation
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        host, _ip = rng.choice(WORKSTATIONS)
        _win(sc, dt, 4688, host, {"SubjectUserName": rng.choice(users),
                                  "NewProcessName": rng.choice(["C:\\Windows\\System32\\notepad.exe",
                                                                "C:\\Program Files\\Office\\excel.exe",
                                                                "C:\\Windows\\explorer.exe"])}, None)
    for _ in range(int(380 * volume)):  # DNS: normal + a few long CDN names (hard negatives)
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        _host, ip = rng.choice(WORKSTATIONS)
        q = rng.choice(BENIGN_DOMAINS)
        if rng.random() < 0.05:
            q = f"img-{rng.randint(1000, 9999)}-thumbnails.{q}"
        _forti_dns(sc, dt, ip, q, None)
        if rng.random() < 0.4:
            _suri(sc, dt, {"event_type": "dns", "src_ip": ip, "dest_ip": DC[1], "dest_port": 53,
                           "proto": "UDP", "dns": {"type": "query", "rrname": q, "rrtype": "A"}}, None)
    for _ in range(int(160 * volume)):  # firewall flows
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        _host, ip = rng.choice(WORKSTATIONS)
        _forti_traffic(sc, dt, ip, rng.choice([DC[1], WEB01[1], "172.22.0.60"]),
                       rng.choice([443, 445, 88, 3389]), "accept", None)
    for _ in range(int(260 * volume)):  # employees browsing the lab apps
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        status = 200 if rng.random() > 0.06 else rng.choice([404, 401])
        _proxy(sc, dt, rng.choice(EMPLOYEE_WEB_IPS), rng.choice(["GET", "GET", "GET", "POST"]),
               rng.choice(LAB_HOSTS), rng.choice(BENIGN_PATHS), status, None)
    for _ in range(int(25 * volume)):  # linux admin activity
        dt = t0 + timedelta(seconds=rng.randint(0, minutes * 60))
        _auth(sc, dt, WEB01[0], "sshd", f"Accepted publickey for deploy from {WORKSTATIONS[2][1]} port {rng.randint(40000, 60000)} ssh2", None)
        if rng.random() < 0.5:
            _auth(sc, dt + timedelta(seconds=30), WEB01[0], "sudo",
                  "  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx", None)
    for m in range(0, minutes, 5):
        _syslog(sc, t0 + timedelta(minutes=m), WEB01[0], "CRON", "(root) CMD (/usr/local/bin/logrotate-lab)", None)
    _syslog(sc, t0 + timedelta(minutes=2), "gw01", "arpwatch",
            "new station 172.22.0.75 00:50:56:aa:10:75 eth0", None)


# ---- attacks --------------------------------------------------------------------

def _a1_spray(sc: Scenario, rng: random.Random, at: datetime, users: list[str], variant: int) -> None:
    host, ip = WORKSTATIONS[0]
    targets = rng.sample(users, k=min(len(users), 22 if variant == 0 else 12))
    gap = 3 if variant == 0 else 20  # variant 1 = "low and slow" spray
    for i, u in enumerate(targets):
        _win(sc, at + timedelta(seconds=i * gap), 4625, DC[0],
             {"TargetUserName": u, "IpAddress": ip, "LogonType": "3", "Status": "0xc000006a"}, "A1")
    _win(sc, at + timedelta(seconds=len(targets) * gap + 5), 4624, DC[0],
         {"TargetUserName": targets[-1], "IpAddress": ip, "LogonType": "3"}, "A1")
    sc.attacks.append({"attack_id": "A1", "mitre": "T1110.003", "name": "Password spraying",
                       "entity": ip, "asset": "dc01", "start": _iso(at),
                       "end": _iso(at + timedelta(seconds=len(targets) * gap + 5))})


def _a2_kerberoast(sc: Scenario, rng: random.Random, at: datetime, variant: int) -> None:
    _host, ip = WORKSTATIONS[1]
    spns = rng.sample(SPNS, k=6 if variant == 0 else 4)
    enc = "0x17" if variant == 0 else "0x18"
    for i, spn in enumerate(spns):
        _win(sc, at + timedelta(seconds=i * 7), 4769, DC[0],
             {"TargetUserName": "m.saleh@CORP.LAB", "ServiceName": spn, "IpAddress": f"::ffff:{ip}",
              "TicketEncryptionType": enc, "Status": "0x0"}, "A2")
    sc.attacks.append({"attack_id": "A2", "mitre": "T1558.003", "name": "Kerberoasting",
                       "entity": ip, "asset": "dc01", "start": _iso(at),
                       "end": _iso(at + timedelta(seconds=len(spns) * 7))})


def _a3_arp(sc: Scenario, rng: random.Random, at: datetime) -> None:
    evil = "02:42:ac:14:00:0a"
    good = "00:09:0f:aa:00:01"
    _syslog(sc, at, "gw01", "arpwatch", f"changed ethernet address {GATEWAY[1]} {evil} ({good}) eth0", "A3")
    for k in range(1, 4):
        mac, old = (good, evil) if k % 2 else (evil, good)
        _syslog(sc, at + timedelta(seconds=k * 20), "gw01", "arpwatch",
                f"flip flop {GATEWAY[1]} {mac} ({old}) eth0", "A3")
    _suri(sc, at + timedelta(seconds=5), {"event_type": "alert", "src_ip": "172.22.0.99", "dest_ip": GATEWAY[1],
                                          "proto": "ARP", "alert": {"signature_id": 2200001, "signature": "SURICATA ARP duplicate IP",
                                                                     "category": "Potential Corporate Privacy Violation", "severity": 2,
                                                                     "action": "allowed"}}, "A3")
    sc.attacks.append({"attack_id": "A3", "mitre": "T1557.002", "name": "ARP spoofing",
                       "entity": GATEWAY[1], "asset": "fw-edge", "start": _iso(at),
                       "end": _iso(at + timedelta(seconds=60))})


def _a4_dns_tunnel(sc: Scenario, rng: random.Random, at: datetime, variant: int) -> None:
    _host, ip = WORKSTATIONS[3]
    n = 70 if variant == 0 else 40
    for i in range(n):
        label = _rand_label(rng, rng.randint(40, 58) if variant == 0 else rng.randint(26, 34))
        q = f"{label}.{rng.randint(0, 9)}.exfil-sync.net"
        dt = at + timedelta(seconds=i * (4 if variant == 0 else 7))
        _forti_dns(sc, dt, ip, q, "A4")
        if i % 2 == 0:
            _suri(sc, dt, {"event_type": "dns", "src_ip": ip, "dest_ip": DC[1], "dest_port": 53, "proto": "UDP",
                           "dns": {"type": "query", "rrname": q, "rrtype": "TXT"}}, "A4")
    sc.attacks.append({"attack_id": "A4", "mitre": "T1071.004", "name": "DNS tunneling",
                       "entity": ip, "asset": "ws-ops-04", "start": _iso(at),
                       "end": _iso(at + timedelta(seconds=n * (4 if variant == 0 else 7)))})


def _a5_web(sc: Scenario, rng: random.Random, at: datetime, variant: int, run_id: str) -> None:
    ua = "red-agent/1.0 (+lab)"
    host = "juice-shop.lab"
    t = at
    for p in ["/", "/rest/products/search?q=", "/api/Users/", "/ftp/", "/rest/admin/application-configuration",
              "/.git/HEAD", "/api/Challenges/", "/robots.txt"]:
        _proxy(sc, t, RED_IP, "GET", host, p, rng.choice([200, 404, 403]), "A5", run_id, "recon", ua)
        t += timedelta(seconds=2)
    payloads = SQLI + XSS + SSRF
    for p in payloads:
        enc = p if variant == 0 else "".join(f"%{ord(c):02X}" for c in p)
        _proxy(sc, t, RED_IP, "GET", host, f"/rest/products/search?q={enc}", rng.choice([200, 500, 400]),
               "A5", run_id, "exploit", ua)
        t += timedelta(seconds=3)
    for i in range(1, 16):  # IDOR enumeration
        _proxy(sc, t, RED_IP, "GET", host, f"/api/Users/{i}", 200 if i < 12 else 401, "A5", run_id, "chain", ua)
        t += timedelta(seconds=2)
    _suri(sc, at + timedelta(seconds=30), {"event_type": "alert", "src_ip": RED_IP, "dest_ip": "172.20.0.20",
                                           "dest_port": 3000, "proto": "TCP",
                                           "http": {"url": "/rest/products/search?q=' OR 1=1--", "status": 500},
                                           "alert": {"signature_id": 2006445, "signature": "ET WEB_SERVER Possible SQL Injection Attempt",
                                                     "category": "Web Application Attack", "severity": 1, "action": "allowed",
                                                     "metadata": {"mitre_technique_id": ["T1190"]}}}, "A5")
    sc.attacks.append({"attack_id": "A5", "mitre": "T1190", "name": "Web exploitation (Red Team)",
                       "entity": RED_IP, "asset": host, "start": _iso(at), "end": _iso(t),
                       "exercise_run_id": run_id})


def _a6_linux(sc: Scenario, rng: random.Random, at: datetime) -> None:
    _auth(sc, at, WEB01[0], "sudo", " www-data : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i", "A6")
    _audit(sc, at + timedelta(seconds=20), "cron_persist", "/usr/bin/crontab", "A6")
    _audit(sc, at + timedelta(seconds=25), "systemd_persist", "/usr/bin/tee", "A6")
    for k in range(3):
        _audit(sc, at + timedelta(seconds=40 + k * 15), "outbound_conn", "/usr/bin/nc", "A6",
               daddr="172.22.0.99", dport="4444")
    _forti_traffic(sc, at + timedelta(seconds=41), WEB01[1], "172.22.0.99", 4444, "accept", "A6")
    sc.attacks.append({"attack_id": "A6", "mitre": "T1548.003", "name": "sudo escalation + persistence",
                       "entity": WEB01[0], "asset": "web01", "start": _iso(at),
                       "end": _iso(at + timedelta(seconds=90))})


def _a7_lateral(sc: Scenario, rng: random.Random, at: datetime) -> None:
    """One stolen account walks from a workstation to many hosts it never used."""
    source = rng.choice(WORKSTATIONS)
    targets = [h for h, _ in [DC, WEB01, *WORKSTATIONS] if h != source[0]]
    rng.shuffle(targets)
    t = at
    for host in targets[: rng.randint(3, len(targets))]:
        _win(sc, t, 4624, host, {"TargetUserName": "svc.backup", "IpAddress": source[1], "LogonType": "3"}, "A7")
        t += timedelta(seconds=rng.randint(5, 40))
    sc.attacks.append({"attack_id": "A7", "mitre": "T1021", "name": "Lateral movement",
                       "entity": source[1], "asset": source[0], "start": _iso(at), "end": _iso(t)})


def _b1_maintenance(sc: Scenario, rng: random.Random, at: datetime) -> None:
    """Benign hard negative: an administrator logging on to one or two servers."""
    hosts = rng.sample([DC[0], WEB01[0]], rng.randint(1, 2))
    for k, host in enumerate(hosts):
        _win(sc, at + timedelta(seconds=30 * k), 4624, host,
             {"TargetUserName": "admin.it", "IpAddress": WORKSTATIONS[2][1], "LogonType": "10"}, None)


def generate_scenario(seed: int = 7, start: datetime | None = None, *, variant: int = 0,
                      volume: float = 1.0, run_id: str = FIXTURE_EXERCISE_RUN_ID,
                      attacks: tuple[str, ...] = ("A1", "A2", "A3", "A4", "A5", "A6")) -> Scenario:
    """Build one hour of logs. Same seed -> byte-identical output."""
    rng = random.Random(seed)
    random.seed(seed)  # helpers use the module RNG for ports/serials
    start = start or datetime(2026, 12, 15, 10, 0, 0, tzinfo=UTC)
    sc = Scenario(start=start)
    users = [f"{n}.{rng.choice(string.ascii_lowercase)}" for n in FIRST]
    _benign(sc, rng, users, 60, volume)
    jitter = lambda m: start + timedelta(minutes=m, seconds=rng.randint(0, 50))  # noqa: E731
    if "A1" in attacks:
        _a1_spray(sc, rng, jitter(10), users, variant)
    if "A2" in attacks:
        _a2_kerberoast(sc, rng, jitter(20), variant)
    if "A3" in attacks:
        _a3_arp(sc, rng, jitter(26))
    if "A4" in attacks:
        _a4_dns_tunnel(sc, rng, jitter(31), variant)
    if "A5" in attacks:
        _a5_web(sc, rng, jitter(40), variant, run_id)
    if "A6" in attacks:
        _a6_linux(sc, rng, jitter(50))
    # Opt-in (datasets use them; the default demo hour stays byte-identical).
    if "A7" in attacks:
        _a7_lateral(sc, rng, jitter(55))
    if "B1" in attacks:
        for minute in (5, 35):
            _b1_maintenance(sc, rng, jitter(minute))
    return sc


def write_scenario(sc: Scenario, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name, lines in sc.lines.items():
        # Each file is time-ordered like a real log.
        (directory / name).write_text("\n".join(sorted(lines, key=_line_time)) + "\n", encoding="utf-8")
    (directory / "ground_truth.json").write_text(
        json.dumps({"start": _iso(sc.start), "attacks": sc.attacks,
                    "labels": {k: v for k, v in sc.truth.items() if v}}, indent=2) + "\n",
        encoding="utf-8")


def _line_time(line: str) -> str:
    if line.startswith("{"):
        rec = json.loads(line)
        return rec.get("TimeCreated") or rec.get("ts") or rec.get("timestamp") or ""
    if line.startswith("date="):
        return line[5:15] + "T" + line[21:29]
    if line.startswith("type="):
        return datetime.fromtimestamp(float(line.split("audit(")[1].split(":")[0]), tz=UTC).isoformat()
    return line[:15]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
