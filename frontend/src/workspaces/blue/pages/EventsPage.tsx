import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Rows3 } from "lucide-react";
import { useBlueAlerts } from "../../../api/hooks";
import { Card, CodeBlock, DataTable, Drawer, EmptyState, ErrorState, Loading, PageHeader, Select, Tag } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { evidenceEvents, prettyRaw } from "../derive";
import { BlueGate } from "../shared";
import s from "../blue.module.css";

/** NormalizedEvent fields (blue/src/blue_team/events.py): the unified schema every collector maps into. */
const SCHEMA = ["event_id", "timestamp_utc", "source_type", "category", "event_code", "action", "outcome", "src_ip", "dst_ip", "dst_port", "host_id", "user", "target_user", "process", "url_path", "http_status", "dns_query", "service_name", "ticket_encryption", "src_mac", "mitre_hint", "raw_log", "correlation"];

type Ev = ReturnType<typeof evidenceEvents>[number];

export default function EventsPage() {
  return (
    <>
      <PageHeader title="Normalized Events" subtitle="Every collector maps its logs into one event schema. The events that became alert evidence are listed with their raw log." srs={["M05-04"]} />
      <BlueGate>
        <Events />
      </BlueGate>
    </>
  );
}

function Events() {
  const q = useBlueAlerts();
  const [src, setSrc] = useState("all");
  const [open, setOpen] = useState<Ev | null>(null);
  const all = useMemo(() => evidenceEvents(q.data ?? []), [q.data]);
  const sources = [...new Set(all.map((e) => e.source))].sort();
  const rows = all.filter((e) => src === "all" || e.source === src);
  const cols = useMemo<ColumnDef<Ev, any>[]>(() => [
    { header: "Time (UTC)", accessorKey: "timestamp_utc", cell: (c) => <span className="mono">{dayTime(c.getValue())}</span> },
    { header: "Source", accessorKey: "source", cell: (c) => <Tag mono>{c.getValue()}</Tag> },
    { header: "Event", accessorKey: "event_id", cell: (c) => <span className="mono dim">{c.getValue()}</span> },
    { id: "raw", header: "Raw log", accessorKey: "raw_log", enableSorting: false, cell: (c) => <span className="mono" style={{ display: "block", maxWidth: 520, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{c.getValue()}</span> },
    { id: "alerts", header: "Evidence for", accessorFn: (e) => e.alerts.join(", "), cell: (c) => c.row.original.alerts.map((a) => <Tag key={a}>{a}</Tag>) },
  ], []);

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  return (
    <div className={s.stack}>
      <Card title="Unified event schema" icon={<Rows3 />}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>{SCHEMA.map((f) => <Tag key={f} mono>{f}</Tag>)}</div>
        <p className={s.note} style={{ marginTop: 10 }}>
          Blue's API exposes only the events attached to alerts as evidence. Browsing the full normalised stream needs an additive read-only route on Blue (owned by the Blue team), which is pending approval; nothing here is simulated.
        </p>
      </Card>
      <Card flush title="Evidence events" subtitle={`${all.length} events across ${q.data!.length} alerts`} actions={
        <Select ariaLabel="Source" value={src} onChange={setSrc} options={[{ value: "all", label: "All sources" }, ...sources.map((x) => ({ value: x, label: x }))]} />
      }>
        <DataTable data={rows} columns={cols} initialSort={[{ id: "timestamp_utc", desc: true }]} onRowClick={setOpen} empty={<EmptyState title="No evidence events" compact />} />
      </Card>
      {open && (
        <Drawer title={`${open.source} event`} subtitle={<span className="mono dim">{open.event_id} · {dayTime(open.timestamp_utc)}</span>} onClose={() => setOpen(null)}>
          <CodeBlock>{prettyRaw(open.raw_log)}</CodeBlock>
          <p className={s.note} style={{ marginTop: 10 }}>Evidence for: {open.alerts.join(", ")}</p>
        </Drawer>
      )}
    </div>
  );
}
