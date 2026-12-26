"""M05-01: perimeter telemetry delivered over syslog UDP/TCP and HTTP."""

from __future__ import annotations

import socket
import time

import pytest
from fastapi.testclient import TestClient

from blue_team.api import create_app
from blue_team.collectors import receiver
from blue_team.collectors.receiver import Intake, route, start_syslog
from blue_team.config import load_settings
from blue_team.normalizer import normalize_directory
from blue_team.service import BlueService

FORTI = ('<189>date=2026-12-15 time=10:30:01 devname="fw-edge" logid="0000000013" type="traffic" '
         'subtype="forward" srcip=172.22.0.71 dstip=172.22.0.40 dstport=88 action="accept"')
EVE = ('<134>Dec 15 10:30:02 ids suricata[9]: {"timestamp":"2026-12-15T10:30:02.000000+0000",'
       '"event_type":"alert","src_ip":"10.10.0.66","dest_ip":"172.22.0.40","dest_port":80,'
       '"alert":{"signature":"ET WEB test","severity":2}}')


def test_unknown_formats_are_rejected():
    assert route("hello there") is None and route('<1>{"a": 1}') is None and route("x" * 20000) is None
    assert route(FORTI)[0] == "fortigate.log" and route(EVE)[0] == "suricata_eve.json"


def test_syslog_needs_an_allow_list(tmp_path):
    with pytest.raises(ValueError):
        start_syslog(Intake(tmp_path), "", "127.0.0.1", 0)


def test_udp_and_tcp_delivery_reaches_the_normalizer(tmp_path):
    intake = Intake(tmp_path / "intake")
    servers = start_syslog(intake, "127.0.0.0/8", "127.0.0.1", 0)
    try:
        address = servers[0].server_address
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(FORTI.encode(), address)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.connect(address)  # loopback: allowed by the test network guard
            tcp.sendall((EVE + "\nnot a log line\n").encode())
        deadline = time.time() + 5
        while (sum(intake.accepted.values()) < 2 or not intake.rejected) and time.time() < deadline:
            time.sleep(0.02)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    events, report = normalize_directory(tmp_path / "empty", also=[intake.directory])
    assert sorted(e.source_type.value for e in events) == ["fortigate", "suricata"]
    assert intake.rejected == 1 and not report.errors


def test_senders_outside_the_allow_list_are_dropped(tmp_path):
    intake = Intake(tmp_path / "intake")
    servers = start_syslog(intake, "10.9.9.9", "127.0.0.1", 0)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(FORTI.encode(), servers[0].server_address)
        time.sleep(0.3)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    assert intake.accepted == {} and not intake.directory.exists()


def _client(tmp_path, model, monkeypatch, token):
    if token:
        monkeypatch.setenv("BLUE_INGEST_TOKEN", token)
    monkeypatch.setenv("BLUE_AUTO_INGEST_SEC", "0")
    (tmp_path / "logs").mkdir()
    svc = BlueService(load_settings(env={"MODE": "standalone", "BLUE_STATE_DIR": str(tmp_path / "state"),
                                         "BLUE_LOG_DIR": str(tmp_path / "logs")}), model)
    return svc, TestClient(create_app(svc))


def test_http_intake_is_authenticated_and_ingested(tmp_path, model, monkeypatch):
    svc, client = _client(tmp_path, model, monkeypatch, "collector-secret")
    url = "/api/v1/blue/events"
    assert client.post(url, content=FORTI).status_code == 401
    ok = {"X-Ingest-Token": "collector-secret"}
    assert client.post(url, content="x" * 1_100_000, headers=ok).status_code == 413
    body = client.post(url, content=f"{FORTI}\n{EVE}\n", headers=ok).json()
    assert body == {"accepted": {"fortigate.log": 1, "suricata_eve.json": 1}, "rejected": 0}
    svc.process_directory()
    assert svc.ingest_report.parsed == {"fortigate": 1, "suricata": 1}


def test_http_intake_is_closed_without_a_token(tmp_path, model, monkeypatch):
    monkeypatch.delenv("BLUE_INGEST_TOKEN", raising=False)
    _, client = _client(tmp_path, model, monkeypatch, None)
    assert client.post("/api/v1/blue/events", content=FORTI, headers={"X-Ingest-Token": ""}).status_code == 503


def test_a_full_store_refuses_the_whole_batch(tmp_path, monkeypatch):
    intake = Intake(tmp_path / "intake")
    intake.accept([FORTI])
    monkeypatch.setattr(receiver, "MAX_FILE_BYTES", 10)
    with pytest.raises(receiver.IntakeFull):
        intake.accept([EVE, FORTI])
    assert not (intake.directory / "suricata_eve.json").exists() and intake.dropped == 2
    intake.accept_unacknowledged([FORTI])  # syslog: counted and logged, never silent
    assert intake.dropped == 3


def test_unparsed_lines_are_kept_in_quarantine(tmp_path):
    intake = Intake(tmp_path / "intake")
    assert intake.accept(["not a log line"]) == {"accepted": {}, "rejected": 1}
    assert (intake.directory / "rejected.log").read_text(encoding="utf-8") == "not a log line\n"


def test_only_processed_lines_are_trimmed(tmp_path, monkeypatch):
    monkeypatch.setattr(receiver, "MAX_FILE_BYTES", 1000)
    path = tmp_path / "fortigate.log"
    path.write_text("".join(f"old-{i:04d}\n" for i in range(70)), encoding="utf-8", newline="\n")
    processed = receiver.marks(tmp_path)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("arrived-during-the-pass\n")
    receiver.compact(tmp_path, processed)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[-1] == "arrived-during-the-pass" and lines[-2] == "old-0069"
    assert all(x.startswith("old-") for x in lines[:-1]) and 20 <= len(lines) - 1 <= 30
