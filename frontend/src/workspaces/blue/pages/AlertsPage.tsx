import { useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import type { ColumnDef } from "@tanstack/react-table";
import { Siren } from "lucide-react";
import type { Alert } from "../../../api/blue";
import { useBlueAlerts } from "../../../api/hooks";
import { Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Select, SeverityPill, Stat, Stats, Tag, Toolbar } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { AlertDrawer } from "../AlertDrawer";
import { detectionKind, sevRank, type DetectionKind } from "../derive";
import { BlueGate, KindPill, TierPill, pct } from "../shared";
import s from "../blue.module.css";

type SevFilter = "all" | "critical" | "high" | "medium" | "low";
type KindFilter = "all" | DetectionKind;

export default function AlertsPage() {
  return (
    <>
      <PageHeader title="Alert Triage (XAI)" subtitle="Rule and ML detections, each with its rule evidence, SHAP explanation, raw events and triage brief." srs={["M06-01", "M06-02", "M06-03", "M06-04"]} />
      <BlueGate>
        <Alerts />
      </BlueGate>
    </>
  );
}

function Alerts() {
  const q = useBlueAlerts();
  const [params, setParams] = useSearchParams();
  const [sev, setSev] = useState<SevFilter>("all");
  const [kind, setKind] = useState<KindFilter>("all");
  const all = q.data ?? [];
  const rows = useMemo(() => all.filter((a) => (sev === "all" || a.severity === sev) && (kind === "all" || detectionKind(a) === kind)), [all, sev, kind]);
  const open = all.find((a) => a.alert_id === params.get("id")) ?? null;
  const setOpen = (a: Alert | null) => setParams((p) => { if (a) p.set("id", a.alert_id); else p.delete("id"); return p; });

  const columns = useMemo<ColumnDef<Alert, any>[]>(
    () => [
      { id: "sev", header: "Severity", accessorFn: (a) => sevRank(a.severity), cell: (c) => <SeverityPill severity={c.row.original.severity} /> },
      { header: "Priority", accessorKey: "priority", meta: { numeric: true }, cell: (c) => pct(c.getValue(), 0) },
      { header: "Alert", accessorKey: "name", cell: (c) => <b>{c.getValue()}</b> },
      { id: "kind", header: "Detected by", accessorFn: (a) => detectionKind(a), cell: (c) => <KindPill alert={c.row.original} /> },
      { header: "ATT&CK", accessorKey: "mitre_ids", enableSorting: false, cell: (c) => (c.getValue() as string[]).map((m) => <Tag key={m} mono>{m}</Tag>) },
      { header: "Entity", accessorKey: "entity", cell: (c) => <span className="mono">{c.getValue() ?? "—"}</span> },
      { id: "asset", header: "Asset", accessorFn: (a) => a.asset?.hostname ?? a.host_id ?? "", cell: (c) => <>{c.getValue() || "—"} <TierPill tier={c.row.original.asset?.criticality_tier} /></> },
      { header: "Confidence", accessorKey: "confidence", meta: { numeric: true }, cell: (c) => pct(c.getValue(), 0) },
      { header: "Detected", accessorKey: "detected_at", cell: (c) => <span className="mono dim">{dayTime(c.getValue())}</span> },
    ],
    [],
  );

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  const by = (k: DetectionKind) => all.filter((a) => detectionKind(a) === k).length;

  return (
    <div className={s.stack}>
      <Card title="Detection mix" icon={<Siren />}>
        <Stats>
          <Stat label="Alerts" value={all.length} />
          <Stat label="Critical / high" value={all.filter((a) => a.severity === "critical" || a.severity === "high").length} />
          <Stat label="Rule + ML agree" value={by("hybrid")} hint="both detectors fired" />
          <Stat label="Rule only" value={by("rule")} />
          <Stat label="ML only" value={by("ml")} hint="behavioural anomaly" />
          <Stat label="Low confidence" value={all.filter((a) => a.low_confidence).length} />
        </Stats>
      </Card>
      <Card flush title="Alerts" actions={
        <Toolbar>
          <Select ariaLabel="Severity" value={sev} onChange={setSev} options={[{ value: "all", label: "All severities" }, ...(["critical", "high", "medium", "low"] as const).map((v) => ({ value: v, label: v }))]} />
          <Select ariaLabel="Detector" value={kind} onChange={setKind} options={[{ value: "all", label: "All detectors" }, { value: "hybrid", label: "Rule + ML" }, { value: "rule", label: "Rule only" }, { value: "ml", label: "ML only" }]} />
        </Toolbar>
      }>
        <DataTable data={rows} columns={columns} initialSort={[{ id: "sev", desc: true }]} onRowClick={setOpen}
          empty={<EmptyState title={all.length ? "No alert matches these filters" : "No alerts yet"} compact>{all.length ? null : "Run an ingest from Telemetry Sources to analyse the log directory."}</EmptyState>} />
      </Card>
      {open && <AlertDrawer alert={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
