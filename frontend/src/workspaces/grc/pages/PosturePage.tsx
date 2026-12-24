import { Link } from "react-router";
import { Gauge, ShieldCheck, TrendingDown, TrendingUp } from "lucide-react";
import { Card, PageHeader, Stat, Stats } from "../../../design-system";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner, PortCard } from "../shared";
import s from "../grc.module.css";

export default function PosturePage() {
  const ev = useEvidence();
  const contained = ev.blue.incidents.filter((i) => i.status === "executed").length;
  const resolved = ev.blue.incidents.filter((i) => typeof i.contract?.resolved_at === "string").length;
  const pending = ev.blue.incidents.filter((i) => i.status === "pending_approval").length;
  const val = (up: boolean, pending: boolean, n: number) => (pending ? "…" : up ? n : "—");
  return (
    <>
      <PageHeader title="Executive Posture" subtitle="Inherent risk rises with verified Red findings; residual risk falls with Blue containment. GRC computes both per asset." srs={["M10-03", "M10-04"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.grid2}>
          <Card title="Inherent-risk inputs (M10-03)" icon={<TrendingUp style={{ color: "var(--red)" }} />} subtitle="live from Red">
            <Stats>
              <Stat label="Verified findings" value={val(ev.red.up, ev.red.pending, ev.red.findings.length)} hint={`exported by Red across ${ev.red.runs} runs`} />
              <Stat label="Assets affected" value={val(ev.red.up, ev.red.pending, new Set(ev.red.findings.map((f) => f.asset_id)).size)} />
            </Stats>
            <p className={s.note} style={{ marginTop: 10 }}>Each verified finding raises the likelihood/exploitability of its asset's risks. <Link to="/red/findings">Findings</Link></p>
          </Card>
          <Card title="Residual-risk inputs (M10-04)" icon={<TrendingDown style={{ color: "var(--blue)" }} />} subtitle="live from Blue">
            <Stats>
              <Stat label="Contained" value={val(ev.blue.up, ev.blue.pending, contained)} />
              <Stat label="Resolved" value={val(ev.blue.up, ev.blue.pending, resolved)} />
              <Stat label="Awaiting approval" value={val(ev.blue.up, ev.blue.pending, pending)} hint="no residual reduction yet" />
            </Stats>
            <p className={s.note} style={{ marginTop: 10 }}>Containment and patch outcomes lower residual risk. <Link to="/blue/incidents">Incidents</Link></p>
          </Card>
        </div>
        <PortCard
          port="grc.posture"
          title="Inherent vs residual risk per asset"
          icon={<Gauge />}
          columns={["Asset", "Inherent (before)", "Inherent (after Red)", "Residual (after Blue)", "Δ posture", "Driving findings", "Driving incidents", "Computed"]}
          what="GRC recalculates each asset's risk from the inputs above and returns before/after values; the before/after delta chart appears here."
        />
        <PortCard port="grc.posture" title="Posture trend" icon={<ShieldCheck />} what="Organisation-wide inherent and residual risk over time, one point per recalculation." />
      </div>
    </>
  );
}
