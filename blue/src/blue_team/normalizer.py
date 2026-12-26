"""M05-04 unified normalizer: raw files from any source -> sorted ``NormalizedEvent`` list.

The normalizer is the only place that knows which parser handles which source.
A bad line never stops ingestion: it is counted in :class:`IngestReport` and skipped,
so one corrupt log cannot blind the SOC.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from blue_team.collectors import fortigate, lab_proxy, linux, suricata, windows
from blue_team.events import NormalizedEvent, SourceType

Parser = Callable[[str], NormalizedEvent | None]


def parser_for(source: SourceType, *, year: int | None = None, host: str | None = None) -> Parser:
    if source is SourceType.FORTIGATE:
        return fortigate.parse
    if source is SourceType.SURICATA:
        return suricata.parse
    if source is SourceType.LAB_PROXY:
        return lab_proxy.parse
    if source is SourceType.WINDOWS:
        return windows.parse
    if source is SourceType.LINUX_AUTH:
        return lambda line: linux.parse_auth(line, year)
    if source is SourceType.LINUX_SYSLOG:
        return lambda line: linux.parse_syslog(line, year)
    if source is SourceType.LINUX_AUDITD:
        return lambda line: linux.parse_auditd(line, host or "linux-host")
    raise ValueError(f"no parser for {source}")


@dataclass
class IngestReport:
    parsed: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)  # recognised but not high-signal
    errors: dict[str, int] = field(default_factory=dict)  # malformed lines
    duplicates: int = 0

    def as_dict(self) -> dict:
        return {"parsed": self.parsed, "skipped": self.skipped, "errors": self.errors,
                "duplicates": self.duplicates}


def normalize_lines(
    source: SourceType,
    lines: Iterable[str],
    report: IngestReport,
    *,
    year: int | None = None,
    host: str | None = None,
) -> list[NormalizedEvent]:
    parse = parser_for(source, year=year, host=host)
    out: list[NormalizedEvent] = []
    key = source.value
    if source is SourceType.LINUX_AUDITD:
        lines = linux.merge_audit_records(lines)
    for line in lines:
        if not line.strip():
            continue
        try:
            ev = parse(line)
        except (ValueError, KeyError, TypeError):
            report.errors[key] = report.errors.get(key, 0) + 1
            continue
        if ev is None:
            report.skipped[key] = report.skipped.get(key, 0) + 1
            continue
        out.append(ev)
        report.parsed[key] = report.parsed.get(key, 0) + 1
    return out


#: Default file name -> source type for a log directory (``samples/`` and ``lab-logs``).
DEFAULT_LAYOUT: dict[str, SourceType] = {
    "fortigate.log": SourceType.FORTIGATE,
    "suricata_eve.json": SourceType.SURICATA,
    "lab_proxy_access.json": SourceType.LAB_PROXY,
    "access.json": SourceType.LAB_PROXY,  # name used by the lab proxy container
    "windows_security.jsonl": SourceType.WINDOWS,
    "auth.log": SourceType.LINUX_AUTH,
    "syslog": SourceType.LINUX_SYSLOG,
    "audit.log": SourceType.LINUX_AUDITD,
}


def normalize_directory(
    directory: Path, *, year: int | None = None, layout: dict[str, SourceType] | None = None,
    also: Iterable[Path] = (),
) -> tuple[list[NormalizedEvent], IngestReport]:
    report = IngestReport()
    seen: set[str] = set()
    events: list[NormalizedEvent] = []
    files = [(d / name, source) for d in (directory, *also)
             for name, source in (layout or DEFAULT_LAYOUT).items()]
    for path, source in files:
        if not path.is_file():
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            for ev in normalize_lines(source, fh, report, year=year):
                if ev.event_id in seen:
                    report.duplicates += 1
                    continue
                seen.add(ev.event_id)
                events.append(ev)
    events.sort(key=lambda e: (e.timestamp_utc, e.event_id))
    return events, report
