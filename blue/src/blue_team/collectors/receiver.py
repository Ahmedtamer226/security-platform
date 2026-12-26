"""M05-01 live intake: telemetry over syslog (UDP/TCP) and HTTP.

Received lines are routed by their format into the same files the normalizer already
reads, under ``<state>/intake/``; the next ingest pass parses them like any other log.

Nothing is acknowledged and then lost. A line in no parsed format is quarantined in
``rejected.log``. When a file is full the whole batch is refused (HTTP 503, so the
collector keeps it and retries); syslog has no acknowledgement, so there it is counted and
logged as dropped. Files are trimmed only after an ingest pass has processed their content.

Events can trigger containment, so both channels fail closed: the syslog listener
starts only with a sender allow-list (``BLUE_SYSLOG_ALLOW``) and the HTTP endpoint only
accepts a collector token. Syslog over UDP can be spoofed: keep it on the lab segment.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socketserver
import threading
from pathlib import Path

MAX_LINE = 16_384
MAX_FILE_BYTES = 20_000_000  # per source: every ingest pass re-reads the files
QUARANTINE = "rejected.log"
_FILES = threading.Lock()  # appends and trimming never interleave
_PRI = re.compile(r"^<\d{1,3}>(?:1 )?")


def route(line: str) -> tuple[str, str] | None:
    """(intake file, line to store) or None when the format is not one Blue parses."""
    line = _PRI.sub("", line.strip(), count=1)
    if not line or len(line) > MAX_LINE:
        return None
    brace = line.find("{")
    if brace >= 0:
        try:
            doc = json.loads(line[brace:])
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            if "event_type" in doc:
                return "suricata_eve.json", line[brace:]
            if "EventID" in doc or "Event" in doc:
                return "windows_security.jsonl", line[brace:]
            return None
    if line.startswith(("type=", "node=")) and "msg=audit(" in line:
        return "audit.log", line
    if "type=" in line and ("devname=" in line or "logid=" in line):
        return "fortigate.log", line
    if re.search(r"\s(sshd|sudo)(\[\d+\])?:\s", line):
        return "auth.log", line
    if re.search(r"\s(CRON|arpwatch)(\[\d+\])?:\s", line):
        return "syslog", line
    return None


class IntakeFull(Exception):
    """A target file is full: nothing from the batch was stored."""


class Intake:
    def __init__(self, directory: Path):
        self.directory = directory
        self.accepted: dict[str, int] = {}
        self.rejected = 0
        self.dropped = 0  # refused because the store was full

    def accept(self, lines: list[str]) -> dict:
        """Store a whole batch or none of it (raises :class:`IntakeFull`)."""
        batch: dict[str, list[str]] = {}
        rejected = 0
        for raw in lines:
            if not raw.strip():
                continue
            routed = route(raw)
            if routed is None:
                rejected += 1
                batch.setdefault(QUARANTINE, []).append(raw.rstrip("\r\n"))
            else:
                batch.setdefault(routed[0], []).append(routed[1])
        with _FILES:
            self.directory.mkdir(parents=True, exist_ok=True)
            full = [n for n in batch if (p := self.directory / n).is_file() and p.stat().st_size >= MAX_FILE_BYTES]
            if full:
                self.dropped += sum(len(v) for v in batch.values())
                raise IntakeFull(", ".join(full))
            for name, items in batch.items():
                with (self.directory / name).open("a", encoding="utf-8") as fh:
                    fh.write("".join(i + "\n" for i in items))
            stored = {n: len(v) for n, v in batch.items() if n != QUARANTINE}
            for name, count in stored.items():
                self.accepted[name] = self.accepted.get(name, 0) + count
            self.rejected += rejected
        return {"accepted": stored, "rejected": rejected}

    def accept_unacknowledged(self, lines: list[str]) -> None:
        """Syslog: the sender cannot be told, so a full store is logged, never ignored."""
        try:
            self.accept(lines)
        except IntakeFull as e:
            print(json.dumps({"level": "ERROR", "service": "blue", "event": "intake_full_dropped",
                              "message": f"{e}: {self.dropped} line(s) dropped so far"}))


def marks(directory: Path) -> dict[str, int]:
    """File sizes before an ingest pass: everything below them will have been processed."""
    with _FILES:
        return {p.name: p.stat().st_size for p in directory.glob("*") if p.is_file() and p.name != QUARANTINE}


def compact(directory: Path, processed: dict[str, int]) -> None:
    """After a successful pass, drop the oldest processed lines of files over half the cap.

    A quarter of the cap of processed history stays for correlation, and everything that
    arrived during the pass is untouched.
    """
    with _FILES:
        for name, size in processed.items():
            path = directory / name
            if size <= MAX_FILE_BYTES // 2 or not path.is_file():
                continue
            data = path.read_bytes()
            cut = data.find(b"\n", max(0, size - MAX_FILE_BYTES // 4) - 1) + 1
            if 0 < cut <= size:
                tmp = path.with_name(name + ".tmp")
                tmp.write_bytes(data[cut:])
                os.replace(tmp, path)


def parse_allow(value: str) -> list:
    return [ipaddress.ip_network(v.strip(), strict=False) for v in value.split(",") if v.strip()]


def _allowed(address: str, networks: list) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in networks)


class _Udp(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        if _allowed(self.client_address[0], self.server.networks):
            self.server.intake.accept_unacknowledged(self.request[0].decode("utf-8", "replace").splitlines())


class _Tcp(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self) -> None:
        if not _allowed(self.client_address[0], self.server.networks):
            return
        while raw := self.rfile.readline(MAX_LINE + 1):
            self.server.intake.accept_unacknowledged([raw.decode("utf-8", "replace")])


class _TcpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_syslog(intake: Intake, allow: str, host: str, port: int) -> list:
    """Start UDP and TCP listeners; returns the servers. Raises without an allow-list."""
    networks = parse_allow(allow)
    if not networks:
        raise ValueError("BLUE_SYSLOG_ALLOW is required: list the sender IPs or CIDRs")
    for attempt in range(20):  # port 0 (tests): the free UDP port may be reserved for TCP
        udp = socketserver.ThreadingUDPServer((host, port), _Udp)
        try:
            servers = [udp, _TcpServer((host, udp.server_address[1]), _Tcp)]
            break
        except OSError:
            udp.server_close()
            if port or attempt == 19:
                raise
    for server in servers:
        server.intake, server.networks = intake, networks
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return servers
