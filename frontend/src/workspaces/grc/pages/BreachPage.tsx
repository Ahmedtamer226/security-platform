import { Link } from "react-router";
import { AlarmClock, Users } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { BreachRow } from "../../../api/grc-read";
import { Card, EmptyState, Loading, PageHeader, Pill } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner, PortCard, PortTag } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import s from "../grc.module.css";

const BREACH_COLS: ColumnDef<BreachRow, any>[] = [
  { header: "Case", id: "case", accessorFn: (b) => b.breach_id.slice(0, 8) },
  { header: "Title", accessorKey: "title" },
  { header: "Regime", id: "regime", accessorFn: (b) => b.regulation ?? "—" },
  { header: "Deadline", id: "deadline", accessorFn: (b) => b.deadline_at ?? "—" },
  { header: "Status", accessorKey: "status" },
];

export default function BreachPage() {
  const ev = useEvidence();
  const open = ev.blue.incidents.filter((i) => typeof i.contract?.resolved_at !== "string");
  const breaches = useGrcRead<BreachRow[]>("grc.breach", "list", (a) => a.breaches());
  return (
    <>
      <PageHeader title="Breach Clocks" subtitle="CSIRT role matrix and live countdowns for statutory breach notification: the GDPR 72-hour window and Egypt PDPL reporting." srs={["M12-03"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.grid2}>
          <Card title="GDPR" icon={<AlarmClock />} actions={<PortTag port="grc.breach" />}>
            <p className={s.note}>Notify the supervisory authority within <b>72 hours</b> of becoming aware of a personal-data breach (Art. 33).</p>
            <div className={s.clock} style={{ marginTop: 10, color: "var(--ink-3)" }}>--:--:--</div>
            <p className={s.note}>A clock starts when GRC opens a breach case and records the awareness time.</p>
          </Card>
          <Card title="Egypt PDPL (Law 151/2020)" icon={<AlarmClock />} actions={<PortTag port="grc.breach" />}>
            <p className={s.note}>Report the breach to the Personal Data Protection Centre within the deadline GRC holds for PDPL.</p>
            <div className={s.clock} style={{ marginTop: 10, color: "var(--ink-3)" }}>--:--:--</div>
            <p className={s.note}>The UI counts down from GRC's deadline; it never computes the statutory period itself.</p>
          </Card>
        </div>
        <Card title="Open Blue incidents" subtitle="candidates for a breach case · live">
          {ev.blue.pending ? <Loading compact /> : open.length === 0 ? <EmptyState compact title="No open incident" /> : (
            open.map((i) => (
              <div key={i.incident_id} style={{ display: "flex", gap: 10, alignItems: "center", padding: "6px 0", borderBottom: "1px dashed var(--line-soft)", fontSize: 13 }}>
                <Link to={`/blue/incidents?id=${i.incident_id}`}><b>{i.alerts[0]?.name ?? i.incident_id}</b></Link>
                <span className="dim">{i.asset?.hostname}</span>
                <span style={{ flex: 1 }} />
                <Pill tone="slate">{i.status}</Pill>
                <span className="faint mono" style={{ fontSize: 11.5 }}>{dayTime(i.alerts[0]?.first_seen)}</span>
              </div>
            ))
          )}
          <p className={s.note} style={{ marginTop: 10 }}>Whether an incident involves personal data, and so starts a clock, is GRC's decision.</p>
        </Card>
        <div className={s.grid2}>
          <LivePortTable port="grc.breach" title="Breach cases" query={breaches} columns={BREACH_COLS} columnsHint={["Case", "Incident", "Regime", "Aware at", "Deadline", "Remaining", "Status"]} emptyTitle="No breach cases opened yet." what="Every open case with a live countdown; overdue cases turn red." />
          <PortCard port="grc.breach" title="CSIRT escalation matrix" icon={<Users />} columns={["Order", "Role", "Holder"]} what="Who is escalated to, in order, for each severity." />
        </div>
      </div>
    </>
  );
}
