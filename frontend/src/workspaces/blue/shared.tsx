import type { ReactNode } from "react";
import { useHealth } from "../../api/hooks";
import { useConfig } from "../../config/ConfigContext";
import { Loading, Pill, ServiceDown, type Tone } from "../../design-system";
import { detectionKind, incidentStage, STAGE_LABEL, type DetectionKind } from "./derive";
import type { Alert, Incident } from "../../api/blue";

/** Renders children only while Blue's /health answers. */
export function BlueGate({ children }: { children: ReactNode }) {
  const h = useHealth("blue");
  const c = useConfig();
  if (h.isPending) return <Loading label="Checking the Blue API…" />;
  if (h.data !== true)
    return (
      <ServiceDown
        service="Blue Team API"
        url={c.urls.blue}
        hint={<>Start it with <code className="mono">python -m blue_team serve</code>, or change the URL in Admin → Settings.</>}
      />
    );
  return <>{children}</>;
}

const KIND_TONE: Record<DetectionKind, Tone> = { hybrid: "purple", rule: "info", ml: "ok" };
const KIND_LABEL: Record<DetectionKind, string> = { hybrid: "rule + ML", rule: "rule", ml: "ML" };
export function KindPill({ alert }: { alert: Pick<Alert, "detection_sources"> }) {
  const k = detectionKind(alert);
  return <Pill tone={KIND_TONE[k]}>{KIND_LABEL[k]}</Pill>;
}

const STAGE_TONE = { pending: "warn", contained: "info", simulated: "warn", dismissed: "slate", failed: "bad", rolled_back: "slate", resolved: "ok" } as const;
export function StagePill({ incident }: { incident: Incident }) {
  const s = incidentStage(incident);
  return <Pill tone={STAGE_TONE[s]} dot={s === "pending"}>{STAGE_LABEL[s]}</Pill>;
}

export function TierPill({ tier }: { tier?: number | null }) {
  if (tier == null) return <span className="faint">—</span>;
  return <Pill tone={tier <= 2 ? "high" : "slate"}>Tier {tier}</Pill>;
}

export const pct = (v: number | null | undefined, d = 1) => (v == null ? "—" : `${(v * 100).toFixed(d)}%`);
