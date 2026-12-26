"""M05-01..04: every collector maps its source into the one canonical event."""

from __future__ import annotations

import json

from blue_team.collectors import fortigate, lab_proxy, linux, suricata, windows
from blue_team.events import Category, SourceType
from blue_team.normalizer import IngestReport, normalize_directory, normalize_lines
from blue_team.samples import generate_scenario, write_scenario


def test_fortigate_dns_and_traffic():
    dns = fortigate.parse('date=2026-12-15 time=10:30:01 devname="fw-edge" logid="1501054802" type="utm" '
                          'subtype="dns" srcip=172.22.0.74 dstip=172.22.0.40 qname="abc.exfil-sync.net" action="pass"')
    assert dns.category is Category.DNS and dns.dns_query == "abc.exfil-sync.net"
    assert dns.timestamp_utc.isoformat() == "2026-12-15T10:30:01+00:00"
    tr = fortigate.parse('date=2026-12-15 time=10:30:02 devname="fw-edge" logid="0000000013" type="traffic" '
                         'srcip=172.22.0.51 dstip=172.22.0.99 dstport=4444 action="accept"')
    assert tr.category is Category.NETWORK and tr.dst_port == 4444 and tr.outcome == "success"


def test_fortigate_eventtime_nanoseconds():
    ev = fortigate.parse('eventtime=1765794601000000000 type="traffic" srcip=1.2.3.4 action="deny"')
    assert ev.timestamp_utc.year == 2025 and ev.outcome == "failure"


def test_suricata_alert_with_mitre_metadata():
    line = json.dumps({"timestamp": "2026-12-15T10:40:01.123456+0000", "event_type": "alert", "src_ip": "172.20.0.10",
                       "dest_ip": "172.20.0.20", "dest_port": 3000, "alert": {"signature_id": 2006445,
                       "signature": "ET WEB_SERVER SQLi", "metadata": {"mitre_technique_id": ["T1190"]}}})
    ev = suricata.parse(line)
    assert ev.category is Category.IDS and ev.event_code == "2006445" and ev.mitre_hint == "T1190"
    assert suricata.parse(json.dumps({"timestamp": "2026-12-15T10:40:01+0000", "event_type": "stats"})) is None


def test_lab_proxy_extracts_api02_into_correlation_only():
    line = json.dumps({"ts": "2026-12-15T10:40:00+00:00", "src_ip": "172.20.0.10", "method": "GET",
                       "host": "juice-shop.lab", "path": "/x?q=1", "status": 200,
                       "exercise_run_id": "66f67171-8704-4437-9b92-de4f9b4715af", "attack_stage": "exploit"})
    ev = lab_proxy.parse(line)
    assert ev.correlation.correlated and ev.correlation.attack_stage == "exploit"
    assert "correlation" not in ev.body()


def test_lab_proxy_bad_exercise_id_is_kept_but_uncorrelated():
    line = json.dumps({"ts": "2026-12-15T10:40:00Z", "src_ip": "1.1.1.1", "method": "GET", "host": "h",
                       "path": "/", "status": 200, "exercise_run_id": "not-a-uuid", "attack_stage": "exploit"})
    ev = lab_proxy.parse(line)
    assert ev is not None and not ev.correlation.correlated and ev.correlation.attack_stage is None


def test_windows_flat_and_evtx_dump_shapes():
    flat = windows.parse(json.dumps({"TimeCreated": "2026-12-15T10:20:00Z", "EventID": 4769, "Computer": "DC01.corp.lab",
                                     "EventData": {"TargetUserName": "m.saleh@CORP.LAB", "ServiceName": "HTTP/x",
                                                   "IpAddress": "::ffff:172.22.0.72", "TicketEncryptionType": "0x17"}}))
    assert flat.src_ip == "172.22.0.72" and flat.ticket_encryption == "0x17" and flat.host_id == "dc01"
    dump = windows.parse(json.dumps({"Event": {"System": {"EventID": 4625, "Computer": "DC01",
                                                          "TimeCreated": {"#attributes": {"SystemTime": "2026-12-15T10:10:00.000Z"}}},
                                               "EventData": {"TargetUserName": "Alice", "IpAddress": "172.22.0.71"}}}))
    assert dump.action == "logon_failure" and dump.user == "alice" and dump.outcome == "failure"


def test_windows_low_signal_ids_are_skipped_and_run_keys_are_persistence():
    assert windows.parse(json.dumps({"TimeCreated": "2026-12-15T10:20:00Z", "EventID": 5156, "EventData": {}})) is None
    ev = windows.parse(json.dumps({"TimeCreated": "2026-12-15T10:20:00Z", "EventID": 13,
                                   "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "WS1",
                                   "EventData": {"TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"}}))
    assert ev.category is Category.PERSISTENCE and ev.mitre_hint == "T1547.001"


def test_linux_auth_sudo_ssh_and_year():
    s = linux.parse_auth("Dec  5 10:50:00 web01 sudo[1234]:  www-data : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash -i", 2026)
    assert s.event_code == "sudo" and s.target_user == "root" and s.process == "/bin/bash -i"
    assert s.timestamp_utc.isoformat() == "2026-12-05T10:50:00+00:00"
    f = linux.parse_auth("Dec 15 10:00:00 web01 sshd[9]: Failed password for invalid user admin from 172.20.0.10 port 4 ssh2", 2026)
    assert f.action == "logon_failure" and f.user == "admin" and f.src_ip == "172.20.0.10"


def test_linux_syslog_arpwatch_and_auditd():
    arp = linux.parse_syslog("Dec 15 10:26:00 gw01 arpwatch[1]: changed ethernet address 172.22.0.1 02:42:ac:14:00:0a "
                             "(00:09:0f:aa:00:01) eth0", 2026)
    assert arp.action == "arp_change" and arp.src_mac == "02:42:ac:14:00:0a" and arp.process == "00:09:0f:aa:00:01"
    au = linux.parse_auditd('type=SYSCALL msg=audit(1765796400.000:1): success=yes node=web01 comm="nc" '
                            'exe="/usr/bin/nc" daddr=172.22.0.99 dport=4444 key="outbound_conn"')
    assert au.action == "outbound_connect" and au.dst_port == 4444 and au.host_id == "web01"
    assert linux.parse_auditd('type=SYSCALL msg=audit(1765796400.000:1): key=(null)') is None


def test_bad_lines_are_counted_not_fatal():
    rep = IngestReport()
    out = normalize_lines(SourceType.WINDOWS, ['{"TimeCreated": "bad", "EventID": 4625}', "not json", ""], rep)
    assert out == [] and rep.errors["windows"] == 1 and rep.skipped["windows"] == 1


def test_directory_normalization_is_sorted_deduplicated_and_complete(tmp_path, schemas):
    import jsonschema

    sc = generate_scenario(11)
    write_scenario(sc, tmp_path)
    events, rep = normalize_directory(tmp_path, year=2026)
    assert set(rep.parsed) == {"fortigate", "suricata", "lab_proxy", "windows", "linux_auth", "linux_syslog", "linux_auditd"}
    assert rep.errors == {}
    assert [e.timestamp_utc for e in events] == sorted(e.timestamp_utc for e in events)
    assert len({e.event_id for e in events}) == len(events)
    attack_lines = sum(1 for v in sc.truth.values() if v)
    assert sum(1 for e in events if sc.truth.get(e.event_id)) == attack_lines
    for e in events[:200]:
        jsonschema.validate(e.to_json(), schemas["event"])


def test_real_auditd_multi_record_events():
    """Records as auditd writes them: split by serial, address only in SOCKADDR."""
    def rec(kind, serial, rest):
        return f"type={kind} msg=audit(1765796400.000:{serial}): {rest}"

    lines = [
        rec("SYSCALL", 7, 'arch=c000003e syscall=42 success=yes auid=1000 uid=0 comm="nc" '
                          'exe="/usr/bin/nc" key="outbound_conn"\x1dAUID="alice"'),
        rec("SOCKADDR", 7, "saddr=0200115CAC1600630000000000000000"),
        rec("PROCTITLE", 7, "proctitle=6E63"),
        rec("SYSCALL", 8, 'syscall=42 success=yes comm="curl" key="outbound_conn"'),
        rec("SOCKADDR", 8, "saddr=0A0001BB00000000" + "20010DB8" + "0" * 22 + "01" + "00000000"),
        rec("SYSCALL", 9, 'syscall=42 success=yes comm="systemd" key="outbound_conn"'),
        rec("SOCKADDR", 9, "saddr=01002F72756E2F7800"),
        rec("SYSCALL", 10, 'syscall=257 success=yes comm="vim" key="systemd_persist"'),
        rec("PATH", 10, 'item=0 name="/etc/systemd/system/x.service"'),
    ]
    report = IngestReport()
    out = normalize_lines(SourceType.LINUX_AUDITD, lines, report, host="web01")
    assert [(e.action, e.dst_ip, e.dst_port) for e in out] == [
        ("outbound_connect", "172.22.0.99", 4444),
        ("outbound_connect", "2001:db8::1", 443),
        ("systemd_unit_modified", None, None),
    ]
    assert out[0].process == "/usr/bin/nc" and out[0].user == "alice"
    assert report.skipped["linux_auditd"] == 1 and not report.errors  # the unix socket
