import { useMemo } from "react";
import { Link } from "react-router";
import type { ColumnDef } from "@tanstack/react-table";
import { RotateCcw, Timer } from "lucide-react";
import type { Incident } from "../../../api/blue";
import { useBlueIncidents, useIncidentAction } from "../../../api/hooks";
import { Button, Card, Chart, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, Stat, Stats, useFeedback } from "../../../design-system";
import { dayTime, fmtDuration, kpiAverages } from "../../../shared/derive";
import { BlueGate, StagePill } from "../shared";
import s from "../blue.module.css";

export default function ValidationPage() {
  return (
    <>
      <PageHeader title="Patch Validation & KPIs" subtitle="Detection, containment and recovery times per incident, and PoC retests that prove a virtual patch works." srs={["M07-04"]} />
      <BlueGate>
        <Validation />
      </BlueGate>
    </>
  );
}

function Validation() {
  const q = useBlueIncidents();
  const act = useIncidentAction();
  const fb = useFeedback();
  const incidents = q.data ?? [];
  const linked = useMemo(() => incidents.filter((i) => i.related_finding_ids.length > 0), [incidents]);

  const retest = async (i: Incident) => {
    const ok = await fb.confirm({
      title: "Replay the related Red PoCs?",
      body: <>Blue replays {i.related_finding_ids.length} PoC(s) against the lab. A finding counts as <b>patched</b> only if the exploit fails and the benign control request still passes.</>,
      confirm: "Retest",
    });
    if (ok) act.mutate({ id: i.incident_id, action: "retest" }, { onSuccess: (r) => fb.toast(r.poc_retests.length ? `Retested ${r.poc_retests.length} PoC(s)` : "No target was tested: no live replayer or no related finding. Any lab-twin prediction is in the incident history.", r.poc_retests.length ? "ok" : "info"), onError: (e) => fb.toast(`Retest failed: ${e.message}`, "error") });
  };

  const cols = useMemo<ColumnDef<Incident, any>[]>(() => [
    { id: "name", header: "Incident", accessorFn: (i) => i.alerts[0]?.name ?? i.incident_id, cell: (c) => <Link to={`/blue/incidents?id=${c.row.original.incident_id}`}>{c.getValue()}</Link> },
    { id: "state", header: "State", accessorFn: (i) => i.status, cell: (c) => <StagePill incident={c.row.original} /> },
    { header: "Action", accessorKey: "action", cell: (c) => <Pill tone="info">{c.getValue() ?? "—"}</Pill> },
    { id: "findings", header: "Findings", meta: { numeric: true }, accessorFn: (i) => i.related_finding_ids.length },
    {
      id: "retests", header: "Last retest", accessorFn: (i) => i.poc_retests.map((r) => r.result).join(","),
      cell: (c) => c.row.original.poc_retests.length === 0 ? <span className="dim">never</span> : c.row.original.poc_retests.map((r) => (
        <Pill key={r.poc_id} tone={r.result === "patched" ? "ok" : r.result === "vulnerable" ? "bad" : "warn"} title={`control ${r.control_check} · ${dayTime(r.retested_at)}`}>{r.result}</Pill>
      )),
    },
    { id: "go", header: "", enableSorting: false, cell: (c) => <Button icon={<RotateCcw />} disabled={act.isPending} onClick={(e) => { e.stopPropagation(); void retest(c.row.original); }}>Retest</Button> },
  ], [act.isPending]);

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  const avg = kpiAverages(incidents);
  const withKpi = incidents.filter((i) => i.kpis.mttd_sec != null || i.kpis.mttc_sec != null || i.kpis.mttr_sec != null);
  const label = (i: Incident) => `${(i.alerts[0]?.name ?? i.incident_id).slice(0, 22)}\n${i.asset?.hostname ?? ""}`;

  return (
    <div className={s.stack}>
      <Card title="Response times" icon={<Timer />}>
        <Stats>
          <Stat label="Mean time to detect" value={fmtDuration(avg.mttd.value)} hint={`${avg.mttd.n}/${incidents.length} incidents`} />
          <Stat label="Mean time to contain" value={fmtDuration(avg.mttc.value)} hint={`${avg.mttc.n}/${incidents.length} incidents`} />
          <Stat label="Mean time to recover" value={fmtDuration(avg.mttr.value)} hint={`${avg.mttr.n}/${incidents.length} incidents`} />
        </Stats>
        <p className={s.note} style={{ marginTop: 10 }}>An average only counts incidents that have reached that stage; “—” means none has yet.</p>
      </Card>
      <Card title="Per incident" subtitle="seconds">
        {withKpi.length === 0 ? <EmptyState title="No timings yet" compact /> : (
          <Chart
            height={300}
            ariaLabel="MTTD, MTTC and MTTR per incident"
            option={{
              tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, valueFormatter: (v: unknown) => (typeof v === "number" ? fmtDuration(v) : "—") },
              legend: { top: 0 },
              grid: { left: 46, right: 12, top: 34, bottom: 54 },
              xAxis: { type: "category", data: withKpi.map(label), axisLabel: { fontSize: 10, interval: 0 } },
              yAxis: { type: "value", name: "s" },
              series: [
                { name: "MTTD", type: "bar", barMaxWidth: 18, itemStyle: { color: "#3b82f6" }, data: withKpi.map((i) => i.kpis.mttd_sec ?? null) },
                { name: "MTTC", type: "bar", barMaxWidth: 18, itemStyle: { color: "#f59e0b" }, data: withKpi.map((i) => i.kpis.mttc_sec ?? null) },
                { name: "MTTR", type: "bar", barMaxWidth: 18, itemStyle: { color: "#22c55e" }, data: withKpi.map((i) => i.kpis.mttr_sec ?? null) },
              ],
            }}
          />
        )}
      </Card>
      <Card title="Virtual-patch retests" subtitle="incidents linked to Red findings" flush>
        <DataTable data={linked} columns={cols} empty={<EmptyState title="No incident is linked to a Red finding" compact>Blue links an incident to findings GRC holds for the active exercise.</EmptyState>} />
      </Card>
    </div>
  );
}
