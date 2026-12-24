import { useMemo } from "react";
import { ChartSpline } from "lucide-react";
import { Card, Chart, EmptyState, Legend, Loading, ServiceDown } from "../../../design-system";
import { bucketAlerts, SEVERITIES, SEV_COLOR } from "../../../shared/derive";
import { useConfig } from "../../../config/ConfigContext";
import type { DashboardData } from "../useDashboardData";

export function DetectionTimeline({ d }: { d: DashboardData }) {
  const c = useConfig();
  const alerts = d.blue.alerts.data;
  const b = useMemo(() => (alerts ? bucketAlerts(alerts, 14) : null), [alerts]);
  const option = useMemo(
    () =>
      b && {
        grid: { left: 34, right: 12, top: 14, bottom: 26 },
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
        xAxis: { type: "category", data: b.labels },
        yAxis: { type: "value", minInterval: 1 },
        series: SEVERITIES.map((sev, i) => ({
          name: sev[0]!.toUpperCase() + sev.slice(1),
          type: "bar",
          stack: "sev",
          barMaxWidth: 22,
          itemStyle: { color: SEV_COLOR[sev], borderRadius: i === SEVERITIES.length - 1 ? [5, 5, 0, 0] : 0 },
          emphasis: { focus: "series" },
          data: b.series[sev],
        })),
      },
    [b],
  );

  return (
    <Card
      title="Detection Timeline"
      icon={<ChartSpline />}
      actions={<Legend items={SEVERITIES.map((x) => ({ label: x, color: SEV_COLOR[x] }))} />}
    >
      {d.blue.up === false ? (
        <ServiceDown service="Blue" url={c.urls.blue} compact />
      ) : !alerts ? (
        <Loading compact />
      ) : !b || !option ? (
        <EmptyState title="No detections yet" compact>
          Ingest the lab logs from Quick Actions.
        </EmptyState>
      ) : (
        <>
          <Chart option={option} height={250} ariaLabel="Blue alerts over time by severity" />
          <div className="faint" style={{ fontSize: 11.5 }}>
            Blue alerts by detection time (log timeline, UTC) · {b.from.slice(0, 16).replace("T", " ")} → {b.to.slice(11, 16)}
          </div>
        </>
      )}
    </Card>
  );
}
