import { useEffect, useState } from "react";
import { Link } from "react-router";
import { AlarmClock } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { BreachRow } from "../../../api/grc-read";
import { Card, EmptyState, Loading, PageHeader, Pill } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { BREACH_FLOWS } from "../flows";
import s from "../grc.module.css";

const BREACH_COLS: ColumnDef<BreachRow, any>[] = [
  { header: "Case", id: "case", accessorFn: (b) => b.breach_id.slice(0, 8) },
  { header: "Title", accessorKey: "title" },
  { header: "Regime", id: "regime", accessorFn: (b) => b.regulation ?? "—" },
  { header: "Deadline", id: "deadline", accessorFn: (b) => b.deadline_at ?? "—" },
  { header: "Status", accessorKey: "status" },
];

/** Time left on GRC's deadline. The period itself is never computed here. */
export function remaining(deadline: string, now: number): string {
  const ms = Date.parse(deadline) - now;
  const s2 = (n: number) => String(n).padStart(2, "0");
  const t = Math.floor(Math.abs(ms) / 1000);
  return `${ms < 0 ? "overdue " : ""}${Math.floor(t / 3600)}:${s2(Math.floor(t / 60) % 60)}:${s2(t % 60)}`;
}

function Clocks({ rows, connected }: { rows: BreachRow[]; connected: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  const running = rows.filter((b) => b.status !== "notified" && b.status !== "not_required");
  return (
    <Card title="Running notification clocks" icon={<AlarmClock />}>
      {!connected ? <p className={s.note}>Not connected: sign in to GRC to see the clocks. GDPR allows 72 hours from awareness (Art. 33).</p>
        : running.length === 0 ? <p className={s.note}>No open breach case.</p>
        : running.map((b) => (
          <div key={b.breach_id} style={{ display: "flex", gap: 12, alignItems: "baseline", flexWrap: "wrap" }}>
            <b>{b.title}</b><span className="dim">{b.regulation}</span>
            {b.deadline_at
              ? <span className={s.clock} style={Date.parse(b.deadline_at) < now ? { color: "var(--bad)" } : undefined}>{remaining(b.deadline_at, now)}</span>
              : <Pill tone="warn">no deadline: {b.status}</Pill>}
          </div>
        ))}
    </Card>
  );
}

export default function BreachPage() {
  const ev = useEvidence();
  const open = ev.blue.incidents.filter((i) => typeof i.contract?.resolved_at !== "string");
  const breaches = useGrcRead<BreachRow[]>("grc.breach", "list", (a) => a.breaches());
  return (
    <>
      <PageHeader title="Breach Clocks" subtitle="CSIRT role matrix and live countdowns for statutory breach notification: the GDPR 72-hour window and Egypt PDPL reporting." srs={["M12-03"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Clocks rows={breaches.data ?? []} connected={breaches.enabled} />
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
          <Workflows title="Breach cases and CSIRT (M12-02, M12-03)" flows={BREACH_FLOWS} />
        </div>
      </div>
    </>
  );
}
