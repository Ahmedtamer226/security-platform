import { Ban, CheckCheck, ShieldPlus, Umbrella } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { STRATEGIES } from "../../../api/ports/contracts";
import type { TreatmentRow } from "../../../api/grc-read";
import { PageHeader } from "../../../design-system";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { TREATMENT_FLOWS } from "../flows";
import s from "../grc.module.css";

const TREATMENT_COLS: ColumnDef<TreatmentRow, any>[] = [
  { header: "Risk", id: "risk", accessorFn: (t) => t.risk_id.slice(0, 8) },
  { header: "Strategy", accessorKey: "strategy" },
  { header: "Plan", id: "plan", accessorFn: (t) => t.description ?? "—" },
  { header: "Cost", id: "cost", accessorFn: (t) => (t.estimated_cost != null ? t.estimated_cost.toLocaleString() : "—"), meta: { numeric: true } },
  { header: "Owner", id: "owner", accessorFn: (t) => t.owner ?? "—" },
  { header: "Status", accessorKey: "status" },
];

const STRATEGY: Record<(typeof STRATEGIES)[number], { label: string; icon: React.ReactNode; text: string }> = {
  mitigate: { label: "Mitigate", icon: <ShieldPlus />, text: "Add or strengthen safeguards to lower likelihood or impact." },
  transfer: { label: "Transfer", icon: <Umbrella />, text: "Shift the financial impact: cyber insurance or outsourcing." },
  avoid: { label: "Avoid", icon: <Ban />, text: "Stop the activity or remove the asset that creates the risk." },
  accept: { label: "Accept", icon: <CheckCheck />, text: "Keep the risk as is. Always locked in PENDING_CISO_APPROVAL until signed." },
};

export default function TreatmentPage() {
  const treatments = useGrcRead<TreatmentRow[]>("grc.treatment", "list", (a) => a.treatments());
  return (
    <>
      <PageHeader title="Treatment & Optimizer" subtitle="Treat every risk with one of four strategies, and choose the safeguard portfolio with the most risk reduction under a budget cap." srs={["M11-01", "M11-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.grid4}>
          {STRATEGIES.map((k) => (
            <div key={k} className={s.tile}>
              <h4><span style={{ color: "var(--purple)" }}>{STRATEGY[k].icon}</span>{STRATEGY[k].label}</h4>
              <p className={s.note}>{STRATEGY[k].text}</p>
            </div>
          ))}
        </div>
        <Workflows title="Treat and optimise (M11-01, M11-02)" flows={TREATMENT_FLOWS} />
        <p className={s.note}>GRC solves the portfolio deterministically over the recorded treatments; the same inputs always give the same answer.</p>
        <LivePortTable port="grc.treatment" title="Treatments" query={treatments} columns={TREATMENT_COLS} columnsHint={["Risk", "Strategy", "Plan", "Cost", "Status", "Updated"]} emptyTitle="No treatments recorded yet." what="Every recorded treatment and its workflow status." />
      </div>
    </>
  );
}
