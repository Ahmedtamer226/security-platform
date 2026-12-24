import { Crosshair, Gauge, ShieldCheck, Activity } from "lucide-react";
import { KpiTile } from "../../../design-system";
import { campaignTotals, runSeries, bucketAlerts } from "../../../shared/derive";
import { useConfig } from "../../../config/ConfigContext";
import { useServiceRows } from "../../../app/status";
import type { DashboardData } from "../useDashboardData";
import s from "../dashboard.module.css";

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

export function KpiRow({ d }: { d: DashboardData }) {
  const c = useConfig();
  const t = campaignTotals(d.red.records);
  const alerts = d.blue.alerts.data ?? [];
  const incidents = d.blue.incidents.data ?? [];
  const pending = incidents.filter((i) => i.status === "pending_approval").length;
  const b = bucketAlerts(alerts, 10);
  const blueSpark = b ? b.labels.map((_, i) => b.series.critical[i]! + b.series.high[i]! + b.series.medium[i]! + b.series.low[i]!) : undefined;
  const rows = useServiceRows().filter((r) => r.state === "ok" || r.state === "bad");
  const up = rows.filter((r) => r.state === "ok").length;

  const redValue = d.red.up === false ? "offline" : d.red.recordsPending && !d.red.records.length ? "…" : t.verified;
  const redCap =
    d.red.up === false
      ? "Red service unreachable"
      : `Verified findings · ${plural(t.runs, "run")} · ${t.weaknesses} weaknesses`;
  const blueValue = d.blue.up === false ? "offline" : d.blue.alerts.isPending ? "…" : alerts.length;
  const blueCap = d.blue.up === false ? "Blue service unreachable" : `Alerts · ${plural(incidents.length, "incident")} · ${pending} awaiting approval`;

  return (
    <div className={`${s.grid} ${s.kpis}`}>
      <KpiTile tone="red" label="Red Team" to="/red/findings" icon={<Crosshair />} value={redValue} caption={redCap} spark={runSeries(d.red.records)} />
      <KpiTile tone="blue" label="Blue Team" to="/blue/alerts" icon={<ShieldCheck />} value={blueValue} caption={blueCap} spark={blueSpark} />
      <KpiTile
        tone="purple"
        label="GRC Risk Posture"
        to="/grc/posture"
        icon={<Gauge />}
        value="—"
        caption={c.mode === "integrated" ? "Awaiting backend integration (port grc.posture)" : "Standalone · awaiting backend integration"}
      />
      <KpiTile
        tone="green"
        label="Platform Health"
        to="/admin/health"
        icon={<Activity />}
        value={rows.length ? `${up}/${rows.length}` : "…"}
        caption="Services online (live /health checks)"
      />
    </div>
  );
}
