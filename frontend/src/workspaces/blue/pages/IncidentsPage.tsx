import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import type { ColumnDef } from "@tanstack/react-table";
import { Siren } from "lucide-react";
import type { Incident } from "../../../api/blue";
import { useBlueIncidents } from "../../../api/hooks";
import { Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, Select, SeverityPill, Stat, Stats } from "../../../design-system";
import { dayTime, fmtDuration } from "../../../shared/derive";
import { IncidentDrawer } from "../IncidentDrawer";
import { incidentStage, sevRank, STAGE_LABEL, type IncidentStage } from "../derive";
import { BlueGate, StagePill, TierPill } from "../shared";
import s from "../blue.module.css";

type Row = Incident & { stage: IncidentStage };
const STAGE_ORDER: Record<IncidentStage, number> = { pending: 0, failed: 1, simulated: 2, contained: 3, rolled_back: 4, dismissed: 5, resolved: 6 };

export default function IncidentsPage() {
  return (
    <>
      <PageHeader title="Incidents & SOAR" subtitle="Grouped alerts with a planned containment. Approve, reject, roll back, retest and resolve them here." srs={["M07-01", "M07-02"]} />
      <BlueGate>
        <Incidents />
      </BlueGate>
    </>
  );
}

function Incidents() {
  const q = useBlueIncidents();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [stage, setStage] = useState<"all" | IncidentStage>("all");
  const rows = useMemo<Row[]>(() => (q.data ?? []).map((i) => ({ ...i, stage: incidentStage(i) })), [q.data]);
  const shown = rows.filter((r) => stage === "all" || r.stage === stage);
  const open = rows.find((r) => r.incident_id === params.get("id")) ?? null;
  const setOpen = (r: Row | null) => setParams((p) => { if (r) p.set("id", r.incident_id); else p.delete("id"); return p; });

  const columns = useMemo<ColumnDef<Row, any>[]>(
    () => [
      { id: "stage", header: "State", accessorFn: (r) => STAGE_ORDER[r.stage], cell: (c) => <StagePill incident={c.row.original} /> },
      { id: "sev", header: "Severity", accessorFn: (r) => (r.alerts[0] ? sevRank(r.alerts[0].severity) : 0), cell: (c) => (c.row.original.alerts[0] ? <SeverityPill severity={c.row.original.alerts[0].severity} /> : "—") },
      { id: "name", header: "Incident", accessorFn: (r) => r.alerts[0]?.name ?? r.incident_id, cell: (c) => <b>{c.getValue()}</b> },
      { id: "asset", header: "Asset", accessorFn: (r) => r.asset?.hostname ?? "", cell: (c) => <>{c.getValue() || "—"} <TierPill tier={c.row.original.asset?.criticality_tier} /></> },
      { header: "Action", accessorKey: "action", cell: (c) => <Pill tone="info">{c.getValue() ?? "—"}</Pill> },
      { id: "gate", header: "Gate", accessorFn: (r) => r.gate?.decision ?? "", cell: (c) => <span className="dim">{String(c.getValue()).replace(/_/g, " ") || "—"}</span> },
      { id: "mttd", header: "MTTD", meta: { numeric: true }, accessorFn: (r) => r.kpis.mttd_sec ?? null, cell: (c) => fmtDuration(c.getValue()) },
      { id: "mttc", header: "MTTC", meta: { numeric: true }, accessorFn: (r) => r.kpis.mttc_sec ?? null, cell: (c) => fmtDuration(c.getValue()) },
      { id: "detected", header: "Detected", accessorFn: (r) => r.alerts[0]?.detected_at ?? "", cell: (c) => <span className="mono dim">{dayTime(c.getValue())}</span> },
    ],
    [],
  );

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  const count = (st: IncidentStage) => rows.filter((r) => r.stage === st).length;

  return (
    <div className={s.stack}>
      <Card title="Queue" icon={<Siren />}>
        <Stats>
          <Stat label="Awaiting approval" value={count("pending")} tone={count("pending") ? "var(--warn)" : undefined} />
          <Stat label="Contained" value={count("contained")} />
          <Stat label="Resolved" value={count("resolved")} />
          <Stat label="Dismissed" value={count("dismissed")} />
          <Stat label="Rolled back" value={count("rolled_back")} />
          <Stat label="Failed" value={count("failed")} />
        </Stats>
      </Card>
      <Card flush title="Incidents" actions={
        <Select ariaLabel="State" value={stage} onChange={setStage} options={[{ value: "all", label: "All states" }, ...(Object.keys(STAGE_LABEL) as IncidentStage[]).map((k) => ({ value: k, label: STAGE_LABEL[k] }))]} />
      }>
        <DataTable data={shown} columns={columns} initialSort={[{ id: "stage", desc: false }]} onRowClick={setOpen} empty={<EmptyState title="No incidents" compact />} />
      </Card>
      {open && <IncidentDrawer incident={open} onClose={() => setOpen(null)} onOpenAlert={(id) => nav(`/blue/alerts?id=${id}`)} />}
    </div>
  );
}
