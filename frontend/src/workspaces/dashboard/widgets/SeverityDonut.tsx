import { useMemo } from "react";
import { ShieldAlert } from "lucide-react";
import { Card, Chart, EmptyState, Loading } from "../../../design-system";
import { SEVERITIES, SEV_COLOR, severityCounts } from "../../../shared/derive";
import type { DashboardData } from "../useDashboardData";

export function SeverityDonut({ d }: { d: DashboardData }) {
  const alerts = d.blue.alerts.data ?? [];
  const counts = severityCounts(alerts, d.red.findings);
  const total = SEVERITIES.reduce((n, k) => n + counts[k], 0);
  const option = useMemo(
    () => ({
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      legend: { orient: "vertical", right: 0, top: "middle", itemWidth: 10, itemHeight: 10, icon: "circle", textStyle: { color: "#a3afc8" } },
      series: [
        {
          type: "pie",
          radius: ["52%", "78%"],
          center: ["36%", "50%"],
          padAngle: 2,
          itemStyle: { borderRadius: 4 },
          label: { show: true, position: "center", formatter: () => `{n|${total}}\n{l|Total}`, rich: { n: { fontSize: 26, fontWeight: 800, color: "#eef2fb" }, l: { fontSize: 12, color: "#a3afc8", padding: [4, 0, 0, 0] } } },
          labelLine: { show: false },
          data: SEVERITIES.map((k) => ({ name: k[0]!.toUpperCase() + k.slice(1), value: counts[k], itemStyle: { color: SEV_COLOR[k] } })),
        },
      ],
    }),
    [counts.critical, counts.high, counts.medium, counts.low, total],
  );
  const loading = (d.blue.up && d.blue.alerts.isPending) || (d.red.up && d.red.findingsPending);
  return (
    <Card title="Threats by Severity" icon={<ShieldAlert />}>
      {loading && !total ? (
        <Loading compact />
      ) : !total ? (
        <EmptyState title="No alerts or verified findings" compact />
      ) : (
        <Chart option={option} height={230} ariaLabel="Threats by severity" />
      )}
      <div className="faint" style={{ fontSize: 11.5 }}>Blue alerts + Red verified findings (CVSS v3.1 band)</div>
    </Card>
  );
}
