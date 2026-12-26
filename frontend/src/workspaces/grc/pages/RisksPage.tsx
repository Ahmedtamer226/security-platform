import { Shield, TriangleAlert } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { STRIDE } from "../../../api/ports/contracts";
import type { RiskRow } from "../../../api/grc-read";
import { Card, PageHeader } from "../../../design-system";
import { useEvidence } from "../../../shared/useEvidence";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { RISK_FLOWS } from "../flows";
import s from "../grc.module.css";

/** Red findings carry STRIDE labels (Finding v1.0 `stride`); match them to the six categories. */
const strideKey = (v: string) => STRIDE.find((c) => c.toLowerCase().startsWith(v.trim().toLowerCase().slice(0, 4)));

const band = (b: { rating?: string | null; score?: number | null }) => b.rating ?? (b.score != null ? String(b.score) : "—");
const RISK_COLS: ColumnDef<RiskRow, any>[] = [
  { header: "Risk", accessorKey: "title" },
  { header: "Asset", id: "asset", accessorFn: (r) => r.asset_id.slice(0, 8) },
  { header: "Methodology", accessorKey: "methodology" },
  { header: "Inherent", id: "inherent", accessorFn: (r) => band(r.inherent) },
  { header: "Residual", id: "residual", accessorFn: (r) => band(r.residual) },
  { header: "Owner", id: "owner", accessorFn: (r) => r.risk_owner ?? "—" },
  { header: "Status", accessorKey: "status" },
  { header: "Treatment", id: "treatment", accessorFn: (r) => r.treatment_status ?? "—" },
];

export default function RisksPage() {
  const ev = useEvidence();
  const risks = useGrcRead<RiskRow[]>("grc.risks", "list", async (a) => (await a.risks()).items);
  const counts = new Map<string, number>();
  for (const f of ev.red.findings) for (const st of f.stride) { const k = strideKey(st); if (k) counts.set(k, (counts.get(k) ?? 0) + 1); }
  return (
    <>
      <PageHeader title="Risk Register" subtitle="Risks scored by a selectable ISRM methodology with transparent weights, plus STRIDE and single-point-of-failure analysis." srs={["M10-01", "M10-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.wide}>
          <LivePortTable port="grc.risks" title="Risk register" icon={<TriangleAlert />} query={risks} columns={RISK_COLS} columnsHint={["Risk", "Asset", "Likelihood", "Impact", "Inherent", "Residual", "STRIDE", "Owner", "Treatment", "Status"]} emptyTitle="No risks in the register yet." what="Every risk with its score under the active methodology; inherent and residual update live from Red and Blue (see Executive Posture)." />
          <Workflows title="Methodologies, threats & risk updates" flows={RISK_FLOWS} />
        </div>
        <div className={s.grid2}>
          <Card title="STRIDE in verified Red findings" icon={<Shield />} subtitle="live">
            <div className={s.grid3} style={{ gap: 8 }}>
              {STRIDE.map((c) => (
                <div key={c} className={s.tile} style={{ padding: 10 }}>
                  <span className="dim" style={{ fontSize: 12 }}>{c}</span>
                  <b style={{ fontSize: 20 }}>{ev.red.pending ? "…" : counts.get(c) ?? 0}</b>
                </div>
              ))}
            </div>
            <p className={s.note} style={{ marginTop: 10 }}>{ev.red.findings.length === 0 && !ev.red.pending ? "No verified finding yet, so no STRIDE label to count." : "Counted from the stride field of each exported finding."}</p>
          </Card>
        </div>
      </div>
    </>
  );
}
