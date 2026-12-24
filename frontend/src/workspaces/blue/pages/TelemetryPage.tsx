import { useState } from "react";
import { Cable, Download, Monitor, Network, Server } from "lucide-react";
import { readLastIngest, useBlueAlerts, useIngest } from "../../../api/hooks";
import { Button, Card, Loading, PageHeader, Pill, Stat, Stats, Tag, useFeedback } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { BlueGate } from "../shared";
import s from "../blue.module.css";

/** Blue's collectors (blue_team/events.py SourceType), grouped by the SRS feature they serve. */
const GROUPS = [
  { srs: "M05-01", title: "Perimeter", icon: <Network />, sources: [["fortigate", "FortiGate firewall"], ["suricata", "Suricata IDS (EVE JSON)"], ["lab_proxy", "Lab reverse proxy"]] },
  { srs: "M05-02", title: "Windows & Active Directory", icon: <Monitor />, sources: [["windows", "Windows Security log (4624/4625/4769…)"]] },
  { srs: "M05-03", title: "Linux", icon: <Server />, sources: [["linux_auth", "auth.log / sshd / sudo"], ["linux_auditd", "auditd"], ["linux_syslog", "syslog / cron"]] },
] as const;

export default function TelemetryPage() {
  return (
    <>
      <PageHeader title="Telemetry Sources" subtitle="The collectors Blue parses, what the last ingest read from each, and a button to re-analyse the log directory." srs={["M05-01", "M05-02", "M05-03"]} />
      <BlueGate>
        <Telemetry />
      </BlueGate>
    </>
  );
}

function Telemetry() {
  const fb = useFeedback();
  const ingest = useIngest();
  const alerts = useBlueAlerts();
  const [last, setLast] = useState(readLastIngest);
  const report = last?.report ?? null;
  const evidenceBySource = new Map<string, number>();
  for (const a of alerts.data ?? []) for (const e of a.evidence) evidenceBySource.set(e.source, (evidenceBySource.get(e.source) ?? 0) + 1);

  const run = async () => {
    const ok = await fb.confirm({
      title: "Ingest the log directory?",
      body: "Blue re-reads every collector's logs, normalises them, runs the rule and ML detectors, and opens incidents for new alerts. Existing incidents are not duplicated.",
      confirm: "Ingest",
    });
    if (!ok) return;
    ingest.mutate(undefined, {
      onSuccess: (r) => {
        setLast(readLastIngest());
        const n = Object.values(r.report?.parsed ?? {}).reduce((a, b) => a + b, 0);
        fb.toast(`Ingested ${n} events → ${r.incidents.length} incident(s)`, "ok");
      },
      onError: (e) => fb.toast(`Ingest failed: ${e.message}`, "error"),
    });
  };

  const total = (k: "parsed" | "skipped" | "errors") => (report ? Object.values(report[k]).reduce((a, b) => a + b, 0) : null);

  return (
    <div className={s.stack}>
      <Card title="Ingestion" icon={<Cable />} subtitle="POST /api/v1/blue/ingest" actions={<Button variant="primary" icon={<Download />} onClick={run} disabled={ingest.isPending}>{ingest.isPending ? "Ingesting…" : "Ingest now"}</Button>}>
        {ingest.isPending ? <Loading label="Normalising and detecting…" /> : (
          <Stats>
            <Stat label="Events parsed" value={total("parsed") ?? "—"} />
            <Stat label="Skipped (low signal)" value={total("skipped") ?? "—"} />
            <Stat label="Malformed lines" value={total("errors") ?? "—"} tone={total("errors") ? "var(--warn)" : undefined} />
            <Stat label="Duplicates dropped" value={report?.duplicates ?? "—"} />
            <Stat label="Last ingest" value={last ? dayTime(last.at) : "—"} hint={last ? "from this browser" : "none from this browser yet"} />
          </Stats>
        )}
        <p className={s.note} style={{ marginTop: 10 }}>Blue keeps no ingest history route, so the figures above are the last report this browser received.</p>
      </Card>
      <div className={s.grid3}>
        {GROUPS.map((g) => (
          <div key={g.srs} className={s.source}>
            <h3><span style={{ color: "var(--blue)" }}>{g.icon}</span>{g.title}<span style={{ flex: 1 }} /><Pill>{g.srs}</Pill></h3>
            {g.sources.map(([id, label]) => {
              const parsed = report?.parsed[id];
              const ev = evidenceBySource.get(id) ?? 0;
              return (
                <div key={id} style={{ borderTop: "1px dashed var(--line-soft)", paddingTop: 8 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <Tag mono>{id}</Tag>
                    <span className="dim" style={{ fontSize: 12 }}>{label}</span>
                  </div>
                  <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap" }}>
                    {parsed != null ? <Pill tone="ok">{parsed} parsed</Pill> : <Pill>{report ? "no lines" : "not ingested here"}</Pill>}
                    {report && (report.skipped[id] ?? 0) > 0 && <Pill>{report.skipped[id]} skipped</Pill>}
                    {report && (report.errors[id] ?? 0) > 0 && <Pill tone="warn">{report.errors[id]} malformed</Pill>}
                    {ev > 0 && <Pill tone="info">{ev} in alert evidence</Pill>}
                  </div>
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}
