import { Gauge } from "lucide-react";
import { AwaitingBackend, Card } from "../../../design-system";
import type { RiskDashboard } from "../../../api/grc-read";
import { LiveBody, LiveTag, useGrcRead } from "../../grc/live";

/** M10-03/M10-04: live inherent and residual risk. GRC computes it; nothing is estimated here.
 *  Reads the same authenticated `grc.posture` port the Executive Posture page uses; falls back to
 *  the awaiting-backend layout in standalone mode or when signed out (it makes no request then). */
export function RiskPosture() {
  const posture = useGrcRead<RiskDashboard>("grc.posture", "dashboard-widget", (a) => a.dashboard());
  if (!posture.enabled) {
    return (
      <Card title="Risk Posture" icon={<Gauge style={{ color: "var(--purple)" }} />}>
        <AwaitingBackend port="grc.posture" srs={["M10-03", "M10-04"]} title="Inherent vs residual risk">
          Verified Red findings raise inherent risk; Blue containment lowers residual risk. GRC computes both.
        </AwaitingBackend>
      </Card>
    );
  }
  return (
    <Card title="Risk Posture" icon={<Gauge style={{ color: "var(--purple)" }} />} subtitle="M10-03/04 · live from GRC" actions={<LiveTag />}>
      <LiveBody query={posture} empty="GRC has no risks to summarise yet.">
        {(d) => {
          const delta = d.summary.inherent_total - d.summary.residual_total;
          return (
            <div style={{ display: "grid", gap: 10 }}>
              <div style={{ display: "flex", gap: 18, alignItems: "baseline" }}>
                <div>
                  <div className="faint" style={{ fontSize: 11.5 }}>Inherent</div>
                  <b style={{ fontSize: 22 }}>{d.summary.inherent_total.toFixed(1)}</b>
                </div>
                <div style={{ color: "var(--dim)" }}>→</div>
                <div>
                  <div className="faint" style={{ fontSize: 11.5 }}>Residual</div>
                  <b style={{ fontSize: 22, color: "var(--green)" }}>{d.summary.residual_total.toFixed(1)}</b>
                </div>
                <div style={{ marginLeft: "auto", textAlign: "right" }}>
                  <div className="faint" style={{ fontSize: 11.5 }}>Δ from containment</div>
                  <b style={{ fontSize: 18, color: delta > 0 ? "var(--green)" : "var(--dim)" }}>
                    {delta > 0 ? "−" : ""}{Math.abs(delta).toFixed(1)}
                  </b>
                </div>
              </div>
              <div className="faint" style={{ fontSize: 12 }}>
                {d.summary.total_assets} assets · {d.summary.critical_risks} critical / {d.summary.high_risks} high risks
              </div>
            </div>
          );
        }}
      </LiveBody>
    </Card>
  );
}
