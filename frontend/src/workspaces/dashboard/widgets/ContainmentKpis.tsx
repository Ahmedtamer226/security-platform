import { Link } from "react-router";
import { Timer } from "lucide-react";
import { Card, EmptyState, Loading, Pill, ServiceDown } from "../../../design-system";
import { fmtDuration, kpiAverages } from "../../../shared/derive";
import { useConfig } from "../../../config/ConfigContext";
import type { DashboardData } from "../useDashboardData";
import s from "../dashboard.module.css";

const STATUS_TONE: Record<string, "warn" | "ok" | "bad" | "slate"> = {
  pending_approval: "warn", executed: "ok", simulated: "warn", failed: "bad", rolled_back: "bad", not_required: "slate",
};

export function ContainmentKpis({ d }: { d: DashboardData }) {
  const c = useConfig();
  const inc = d.blue.incidents.data;
  const k = inc ? kpiAverages(inc) : null;
  const byStatus = new Map<string, number>();
  (inc ?? []).forEach((i) => byStatus.set(i.status, (byStatus.get(i.status) ?? 0) + 1));
  return (
    <Card title="Containment KPIs" icon={<Timer />} actions={<Link className="dim" style={{ fontSize: 12.5 }} to="/blue/validation">Details →</Link>}>
      {d.blue.up === false ? (
        <ServiceDown service="Blue" url={c.urls.blue} compact />
      ) : !inc || !k ? (
        <Loading compact />
      ) : !inc.length ? (
        <EmptyState title="No incidents yet" compact />
      ) : (
        <>
          <div className={s.kpiTrio}>
            {([["MTTD", k.mttd], ["MTTC", k.mttc], ["MTTR", k.mttr]] as const).map(([label, v]) => (
              <div key={label} className={s.kpiBox} title={`mean over ${v.n} of ${inc.length} incidents`}>
                <b>{fmtDuration(v.value)}</b>
                <span>{label}</span>
                <small>{v.n}/{inc.length} incidents</small>
              </div>
            ))}
          </div>
          <div className={s.statusRow}>
            {[...byStatus.entries()].map(([st, n]) => (
              <Pill key={st} tone={STATUS_TONE[st] ?? "slate"}>
                {n} {st.replace(/_/g, " ")}
              </Pill>
            ))}
          </div>
          <p className={s.note}>Means over the incidents that report each KPI (M07-04); "—" until one does.</p>
        </>
      )}
    </Card>
  );
}
