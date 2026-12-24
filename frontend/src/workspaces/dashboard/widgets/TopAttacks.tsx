import { useMemo } from "react";
import { Target } from "lucide-react";
import { Card, Chart, EmptyState, Loading } from "../../../design-system";
import { topAttackTypes } from "../../../shared/derive";
import type { DashboardData } from "../useDashboardData";

const COLORS = ["#f0444f", "#3b82f6", "#f97316", "#a259f7", "#22b8cf", "#6b7a99"];

export function TopAttacks({ d }: { d: DashboardData }) {
  const alerts = d.blue.alerts.data;
  const findings = d.red.findings;
  const top = useMemo(() => topAttackTypes(alerts ?? [], findings, 5), [alerts, findings]);
  const rows = useMemo(() => [...top.rows].reverse(), [top]);
  const option = useMemo(
    () => ({
      grid: { left: 8, right: 44, top: 4, bottom: 4 }, // ECharts 6 keeps axis labels inside the box by default (outerBounds)
      tooltip: {
        trigger: "item",
        formatter: (p: { name: string; value: number; dataIndex: number }) => {
          const m = rows[p.dataIndex]?.mitre ?? [];
          return `${p.name}<br/>${p.value} (${Math.round((100 * p.value) / top.total)}%)${m.length ? `<br/><span style="color:#a3afc8">${m.join(", ")}</span>` : ""}`;
        },
      },
      xAxis: { type: "value", show: false },
      yAxis: {
        type: "category",
        data: rows.map((r) => r.name),
        axisLabel: { color: "#a3afc8", width: 130, overflow: "truncate" },
        axisLine: { show: false },
      },
      series: [
        {
          type: "bar",
          barWidth: 12,
          data: rows.map((r, i) => ({ value: r.count, itemStyle: { color: COLORS[(rows.length - 1 - i) % COLORS.length], borderRadius: 6 } })),
          label: { show: true, position: "right", color: "#a3afc8", formatter: (p: { value: number }) => `${Math.round((100 * p.value) / top.total)}%` },
          showBackground: true,
          backgroundStyle: { color: "#16213b", borderRadius: 6 },
        },
      ],
    }),
    [rows, top.total],
  );
  return (
    <Card title="Top Attack Types" icon={<Target />}>
      {d.blue.alerts.isPending && d.blue.up ? (
        <Loading compact />
      ) : !top.total ? (
        <EmptyState title="Nothing detected yet" compact />
      ) : (
        <Chart option={option} height={Math.max(150, rows.length * 38)} ariaLabel="Top attack types" />
      )}
      <div className="faint" style={{ fontSize: 11.5 }}>Detection and finding names, MITRE ATT&CK on hover</div>
    </Card>
  );
}
