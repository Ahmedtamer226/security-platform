# ADR-006: Blue normalized event and collectors (M05)

**Status:** Proposed (Blue Team) · **Date:** 2026-12-18 · **Owner:** Youssef

## Context

SRS M05 asks for logs from at least two perimeter vendors, Windows/AD and Linux, mapped
into one canonical schema (`timestamp_utc, src_ip, dst_ip, host_id, user, process,
mitre_hint, raw_log`). Rules, ML, triage and SOAR must never read vendor fields.

## Decision

1. **One parser per source**, all returning `NormalizedEvent`: FortiGate key=value syslog
   and Suricata EVE JSON (perimeter), the nginx lab proxy JSON log (Red's web traffic),
   Windows Security/Sysmon JSON (flat and `evtx_dump` shapes), Linux `auth.log`, `syslog`
   (CRON, arpwatch) and `auditd` (rules tagged with `-k` keys).
2. **Schema = SRS fields + a few typed fields** the detectors need (`event_code`, `action`,
   `outcome`, `dns_query`, `ticket_encryption`, ...). ECS names are recorded in
   `ECS_FIELD_MAP`; the JSON Schema is `blue/contracts/normalized_event.schema.json`.
3. **High-signal filter at the collector.** Windows keeps 4624/4625/4768/4769/4688/4698/
   4720/4732 and Sysmon 1/3/13/19-21; a registry write counts as persistence only under the
   Run keys. This is the "without degrading host performance" requirement.
4. **API-02 correlation is a separate sub-object** (`correlation`), never part of the event
   body. Missing or non-UUID exercise IDs are kept but marked `correlated: false`.
5. **Bad input never stops ingestion.** Malformed lines are counted (`IngestReport`),
   duplicates are dropped by a content hash `event_id`, output is time-sorted.

## Consequences

- Adding a vendor = one parser file and one line in `DEFAULT_LAYOUT`.
- The lab has no real FortiGate/AD (A-02). `blue_team.samples` generates synthetic,
  realistic logs with ground truth; in the integrated lab `blue-logsim` writes them into
  the `lab-logs` volume next to the real proxy log.
