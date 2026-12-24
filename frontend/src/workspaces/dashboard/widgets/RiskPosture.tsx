import { Gauge } from "lucide-react";
import { AwaitingBackend, Card } from "../../../design-system";

/** M10-03/M10-04: live inherent and residual risk. GRC computes it; nothing is estimated here. */
export function RiskPosture() {
  return (
    <Card title="Risk Posture" icon={<Gauge style={{ color: "var(--purple)" }} />}>
      <AwaitingBackend port="grc.posture" srs={["M10-03", "M10-04"]} title="Inherent vs residual risk">
        Verified Red findings raise inherent risk; Blue containment lowers residual risk. GRC computes both.
      </AwaitingBackend>
    </Card>
  );
}
