import { useMemo } from "react";
import { Link } from "react-router";
import { History } from "lucide-react";
import { Card, EmptyState, Loading, Pill } from "../../../design-system";
import { activityFeed, hhmm } from "../../../shared/derive";
import type { DashboardData } from "../useDashboardData";
import s from "../dashboard.module.css";

const DOT: Record<string, string> = {
  ok: "var(--ok)", bad: "var(--bad)", warn: "var(--warn)", info: "var(--blue)", critical: "var(--sev-critical)",
  high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", slate: "var(--slate)",
};

export function RecentActivity({ d }: { d: DashboardData }) {
  const incidents = d.blue.incidents.data;
  const feed = useMemo(() => activityFeed(d.red.records, incidents ?? []).slice(0, 8), [d.red.records, incidents]);
  const loading = (d.red.up && d.red.recordsPending) || (d.blue.up && d.blue.incidents.isPending);
  return (
    <Card title="Recent Activity" icon={<History />} actions={<Link className="dim" style={{ fontSize: 12.5 }} to="/admin/audit">View all →</Link>}>
      {loading && !feed.length ? (
        <Loading compact />
      ) : !feed.length ? (
        <EmptyState title="No activity yet" compact />
      ) : (
        <ul className={s.feed}>
          {feed.map((e, i) => (
            <li key={`${e.ts}-${i}`} title={`${e.ts} · ${e.actor}`}>
              <span className={s.dot} style={{ background: DOT[e.tone] }} />
              <span className={s.t}>{hhmm(e.ts)}</span>
              <span className={s.msg}>{e.text}</span>
              <Pill tone={e.source === "red" ? "critical" : "info"}>{e.source}</Pill>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
