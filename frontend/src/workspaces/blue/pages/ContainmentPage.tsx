import { useMemo } from "react";
import { Link } from "react-router";
import type { ColumnDef } from "@tanstack/react-table";
import { Gauge, ShieldAlert, ShieldBan } from "lucide-react";
import type { ContainmentRule, Incident } from "../../../api/blue";
import { useBlueContainment, useBlueIncidents } from "../../../api/hooks";
import { Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, Stat, Stats } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { gateDecisions } from "../derive";
import { BlueGate, StagePill, TierPill } from "../shared";
import s from "../blue.module.css";

export default function ContainmentPage() {
  return (
    <>
      <PageHeader title="Containment & Safety" subtitle="Rules currently enforced at the lab proxy, the gate decision behind every incident, and what each driver actually did." srs={["M07-03"]} />
      <BlueGate>
        <Containment />
      </BlueGate>
    </>
  );
}

type RuleRow = ContainmentRule & { incident?: Incident };
type GateRow = ReturnType<typeof gateDecisions>[number];

function Containment() {
  const rules = useBlueContainment();
  const inc = useBlueIncidents();
  const byId = useMemo(() => new Map((inc.data ?? []).map((i) => [i.incident_id, i])), [inc.data]);
  const ruleRows = useMemo<RuleRow[]>(() => (rules.data?.rules ?? []).map((r) => ({ ...r, incident: r.incident_id ? byId.get(r.incident_id) : undefined })), [rules.data, byId]);
  const gates = useMemo(() => gateDecisions(inc.data ?? []), [inc.data]);
  const drivers = useMemo(() => (inc.data ?? []).flatMap((i) => i.drivers), [inc.data]);

  const ruleCols = useMemo<ColumnDef<RuleRow, any>[]>(() => [
    { header: "Rule", accessorKey: "rule_id", cell: (c) => <span className="mono">{c.getValue() ?? "—"}</span> },
    { header: "Action", accessorKey: "action", cell: (c) => <Pill tone="info">{c.getValue()}</Pill> },
    { header: "Value", accessorKey: "value", cell: (c) => <span className="mono">{c.getValue()}</span> },
    { id: "incident", header: "Incident", accessorFn: (r) => r.incident?.alerts[0]?.name ?? r.incident_id ?? "", cell: (c) => c.row.original.incident_id ? <Link to={`/blue/incidents?id=${c.row.original.incident_id}`}>{c.getValue()}</Link> : "—" },
    { id: "state", header: "Incident state", accessorFn: (r) => r.incident?.status ?? "", cell: (c) => (c.row.original.incident ? <StagePill incident={c.row.original.incident} /> : <span className="faint">—</span>) },
    { header: "Since", accessorKey: "created_at", cell: (c) => <span className="mono dim">{dayTime(c.getValue())}</span> },
  ], []);

  const gateCols = useMemo<ColumnDef<GateRow, any>[]>(() => [
    { header: "Decision", accessorKey: "decision", cell: (c) => <Pill tone={c.getValue() === "auto_execute" ? "ok" : "warn"}>{String(c.getValue()).replace(/_/g, " ")}</Pill> },
    { id: "asset", header: "Asset", accessorFn: (r) => r.incident.asset?.hostname ?? "", cell: (c) => <>{c.getValue() || "—"} <TierPill tier={c.row.original.incident.asset?.criticality_tier} /></> },
    { id: "action", header: "Action", accessorFn: (r) => r.incident.action ?? "", cell: (c) => <span className="mono">{c.getValue()}</span> },
    { header: "Why", accessorKey: "reason", cell: (c) => <span className="dim">{c.getValue()}</span> },
  ], []);

  if (rules.isPending || inc.isPending) return <Loading />;
  if (rules.isError) return <ErrorState error={rules.error} />;
  if (inc.isError) return <ErrorState error={inc.error} />;
  const auto = gates.filter((g) => g.decision === "auto_execute").length;
  const human = gates.filter((g) => g.decision === "pending_approval").length;
  const simulated = drivers.filter((d) => d.status === "simulated").length;

  return (
    <div className={s.stack}>
      <Card title="Safety summary" icon={<Gauge />}>
        <Stats>
          <Stat label="Active rules" value={ruleRows.length} hint={`proxy revision ${rules.data.revision} · ${dayTime(rules.data.updated_at)}`} />
          <Stat label="Auto-executed" value={auto} hint="low-tier target, high confidence" />
          <Stat label="Held for a human" value={human} hint="critical asset or low confidence" />
          <Stat label="Driver runs" value={drivers.length} hint={`${simulated} simulated (dry run)`} />
        </Stats>
      </Card>
      <Card title="Enforced at the lab proxy" icon={<ShieldBan />} subtitle="GET /api/v1/blue/containment" flush>
        <DataTable data={ruleRows} columns={ruleCols} empty={<EmptyState title="No containment rule is active" compact />} />
      </Card>
      <div className={s.wide}>
        <Card title="Gate decisions" icon={<ShieldAlert />} subtitle="why each containment ran or waited" flush>
          <DataTable data={gates} columns={gateCols} empty={<EmptyState title="No decision yet" compact />} />
        </Card>
        <Card title="Self-DoS protection">
          <ul className={s.note} style={{ paddingLeft: 18, margin: 0 }}>
            <li>Tier 1–2 assets are never contained automatically: a named analyst must approve.</li>
            <li>Automatic containment needs a tier 3–4 target <i>and</i> high confidence; anything else waits.</li>
            <li>Protected infrastructure (gateway, domain controller, SIEM, firewall…) and protected accounts are never blocked, isolated or disabled.</li>
            <li>Firewall, iptables and AD drivers run as a dry run (status <b>simulated</b>): they build the exact command but only the lab proxy enforces.</li>
            <li>Every rule records its incident, so a rollback removes exactly what that incident added.</li>
          </ul>
          <p className={s.note} style={{ marginTop: 10 }}>
            The exact protected list and thresholds live in <code>blue/config/blue.yaml</code>; no Blue route exposes them yet, so they are not listed here.
          </p>
        </Card>
      </div>
    </div>
  );
}
