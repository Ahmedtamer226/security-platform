import { Link } from "react-router";
import { Gauge, TrendingDown, TrendingUp } from "lucide-react";
import type { RiskDashboard } from "../../../api/grc-read";
import { Card, PageHeader, Stat, Stats } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner, PortCard } from "../shared";
import { LiveBody, LiveTag, useGrcRead } from "../live";
import s from "../grc.module.css";

export default function PosturePage() {
  const ev = useEvidence();
  const posture = useGrcRead<RiskDashboard>("grc.posture", "dashboard", (a) => a.dashboard());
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
        {posture.enabled ? (
          <Card title="GRC risk posture" icon={<Gauge />} subtitle="live from GRC" actions={<LiveTag />}>
            <LiveBody query={posture} empty="GRC has no risks to summarise yet.">
              {(d) => (
                <>
                  <Stats>
                    <Stat label="Total risks" value={d.summary.total_risks} />
                    <Stat label="Critical" value={d.summary.critical_risks} />
                    <Stat label="High" value={d.summary.high_risks} />
                    <Stat label="Inherent total" value={d.summary.inherent_total} hint="before treatment" />
                    <Stat label="Residual total" value={d.summary.residual_total} hint="after Blue containment" />
                    <Stat label="Assets" value={d.summary.total_assets} />
                    <Stat label="Open findings" value={d.summary.open_findings} />
                  </Stats>
                  <p className={s.note} style={{ marginTop: 10 }}>
                    Residual distribution:{" "}
                    {Object.entries(d.residual_distribution).map(([k, v]) => `${k} ${v}`).join(" · ") || "—"}
                  </p>
                  {d.risk_by_asset.length > 0 && (
                    <table className={s.delta} aria-label="Posture before and after containment, per asset">
                      <thead><tr><th>Asset</th><th>Inherent (before)</th><th>Residual (after)</th><th>Δ posture</th></tr></thead>
                      <tbody>
                        {d.risk_by_asset.map((a) => (
                          <tr key={a.asset_id}>
                            <td>{a.hostname ?? a.asset_id.slice(0, 8)}</td><td>{a.inherent_total}</td><td>{a.residual_total}</td>
                            <td>{a.residual_total - a.inherent_total}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                  {d.recent_containments.length > 0 && (
                    <table className={s.delta} aria-label="Latest residual risk changes from Blue incidents">
                      <thead><tr><th>Latest change on</th><th>Before</th><th>After</th><th>When</th></tr></thead>
                      <tbody>
                        {d.recent_containments.map((c) => (
                          <tr key={`${c.risk_id}-${c.at}`}>
                            <td>{c.hostname ?? "—"}</td><td>{c.residual_before ?? "—"}</td><td>{c.residual_after}</td><td>{dayTime(c.at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </>
              )}
            </LiveBody>
          </Card>
        ) : (
          <PortCard
            port="grc.posture"
            title="Inherent vs residual risk per asset"
            icon={<Gauge />}
            columns={["Asset", "Inherent (before)", "Inherent (after Red)", "Residual (after Blue)", "Δ posture", "Driving findings", "Driving incidents", "Computed"]}
            what="GRC recalculates each asset's risk from the inputs above and returns before/after values; the before/after delta chart appears here."
          />
        )}
      </div>
    </>
  );
}
