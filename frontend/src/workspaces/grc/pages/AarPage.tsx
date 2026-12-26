import { Link } from "react-router";
import { ClipboardCheck } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { AarRow } from "../../../api/grc-read";
import { Card, EmptyState, Loading, PageHeader, Pill } from "../../../design-system";
import { fmtDuration } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { AAR_FLOWS } from "../flows";
import s from "../grc.module.css";

const AAR_COLS: ColumnDef<AarRow, any>[] = [
  { header: "AAR", id: "aar", accessorFn: (r) => r.aar_id.slice(0, 8) },
  { header: "Exercise", id: "exercise", accessorFn: (r) => r.exercise_run_id.slice(0, 8) },
  { header: "Status", accessorKey: "status" },
];

export default function AarPage() {
  const ev = useEvidence();
  const sec = (v: unknown) => (typeof v === "number" ? v : null);
  const aars = useGrcRead<AarRow[]>("grc.aar", "list", (a) => a.aars());
  return (
    <>
      <PageHeader title="After-Action Reviews" subtitle="Blue's incident timelines, measured against SLAs, drafted into structured AARs with policy-update recommendations." srs={["M12-04"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Card title="Incident timelines (input)" icon={<ClipboardCheck />} subtitle="live from Blue" flush>
          {ev.blue.pending ? <div style={{ padding: 14 }}><Loading compact /></div> : ev.blue.incidents.length === 0 ? <div style={{ padding: 14 }}><EmptyState compact title="No incident yet" /></div> : (
            <div style={{ overflowX: "auto" }}>
              <table className={s.ghostTable}>
                <thead><tr><th>Incident</th><th>Asset</th><th>Status</th><th>MTTD</th><th>MTTC</th><th>MTTR</th></tr></thead>
                <tbody>
                  {ev.blue.incidents.map((i) => (
                    <tr key={i.incident_id} style={{ borderBottom: "1px solid var(--line-soft)" }}>
                      <td style={{ padding: "8px 12px" }}><Link to={`/blue/incidents?id=${i.incident_id}`}>{i.alerts[0]?.name ?? i.incident_id.slice(0, 8)}</Link></td>
                      <td style={{ padding: "8px 12px" }} className="dim">{i.asset?.hostname ?? "—"}</td>
                      <td style={{ padding: "8px 12px" }}><Pill tone="slate">{i.status}</Pill></td>
                      <td style={{ padding: "8px 12px" }} className="mono">{fmtDuration(sec(i.kpis.mttd_sec))}</td>
                      <td style={{ padding: "8px 12px" }} className="mono">{fmtDuration(sec(i.kpis.mttc_sec))}</td>
                      <td style={{ padding: "8px 12px" }} className="mono">{fmtDuration(sec(i.kpis.mttr_sec))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className={s.note} style={{ padding: "10px 14px" }}>The times are Blue's own measurements. The SLA targets and the met/missed verdicts come from GRC: read a drafted review below.</p>
        </Card>
        <LivePortTable port="grc.aar" title="Drafted AARs" query={aars} columns={AAR_COLS} columnsHint={["Incident", "Summary", "SLA verdicts", "Recommendations", "Policy updates", "Drafted"]} emptyTitle="No AARs drafted yet." what="One structured AAR per closed incident: what happened, which SLAs were met, and recommended policy updates linked to the Policy Hierarchy." />
        <Workflows title="Draft, read and submit reviews (M12-04)" flows={AAR_FLOWS} />
      </div>
    </>
  );
}
