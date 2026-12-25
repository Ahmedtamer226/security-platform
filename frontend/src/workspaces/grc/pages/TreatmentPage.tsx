import { useState } from "react";
import { Ban, Calculator, CheckCheck, ShieldPlus, Umbrella } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { STRATEGIES } from "../../../api/ports/contracts";
import type { TreatmentRow } from "../../../api/grc-read";
import { Card, PageHeader, Pill, Select } from "../../../design-system";
import { parseBudget } from "../derive";
import { Field, GrcBanner, inputClass, PortCard, PortSubmit, PortTag } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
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
  const [riskId, setRiskId] = useState("");
  const [strategy, setStrategy] = useState<(typeof STRATEGIES)[number]>("mitigate");
  const [detail, setDetail] = useState("");
  const [cost, setCost] = useState("");
  const [budget, setBudget] = useState("");
  const costOk = cost === "" || parseBudget(cost) !== null;
  const budgetVal = parseBudget(budget);
  const valid = riskId.trim() !== "" && detail.trim().length >= 10 && costOk;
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
        <div className={s.grid2}>
          <Card title="Record a treatment (M11-01)" actions={<PortTag port="grc.treatment" />}>
            <div className={s.stack} style={{ gap: 12 }}>
              <Field label="Risk ID" hint="from the risk register"><input className={inputClass()} value={riskId} onChange={(e) => setRiskId(e.target.value)} /></Field>
              <Select label="Strategy" value={strategy} onChange={setStrategy} options={STRATEGIES.map((k) => ({ value: k, label: STRATEGY[k].label }))} />
              <Field label="Plan" error={detail && detail.trim().length < 10 ? "Describe the treatment (10+ characters)" : null}>
                <textarea className={inputClass(!!detail && detail.trim().length < 10)} value={detail} onChange={(e) => setDetail(e.target.value)} />
              </Field>
              <Field label="Cost" hint="optional, in the organisation's currency" error={costOk ? null : "A positive amount, up to 2 decimals"}>
                <input className={inputClass(!costOk)} inputMode="decimal" value={cost} onChange={(e) => setCost(e.target.value)} />
              </Field>
              {strategy === "accept" && <Pill tone="warn">Acceptance goes to PENDING_CISO_APPROVAL (M11-03)</Pill>}
            </div>
            <PortSubmit port="grc.treatment" label="Save treatment" valid={valid} />
          </Card>
          <Card title="Budget-constrained optimizer (M11-02)" icon={<Calculator />} actions={<PortTag port="grc.optimizer" />}>
            <Field label="Budget cap" hint={budgetVal ? `Cap: ${budgetVal.toLocaleString()}` : "total spend allowed across selected safeguards"} error={budget && !budgetVal ? "A positive amount, up to 2 decimals" : null}>
              <input className={inputClass(!!budget && !budgetVal)} inputMode="decimal" value={budget} onChange={(e) => setBudget(e.target.value)} />
            </Field>
            <p className={s.note} style={{ marginTop: 10 }}>GRC solves this deterministically (knapsack / integer linear programming) over the candidate safeguards in the register; the same inputs always give the same portfolio.</p>
            <PortSubmit port="grc.optimizer" label="Optimise portfolio" valid={budgetVal !== null} />
          </Card>
        </div>
        <PortCard port="grc.optimizer" title="Selected portfolio" columns={["Safeguard", "Cost", "Risk reduction", "Risks covered", "Cumulative cost"]} what="The chosen safeguards, total cost against the cap and total risk reduction, with the cost/benefit frontier chart." />
        <LivePortTable port="grc.treatment" title="Treatments" query={treatments} columns={TREATMENT_COLS} columnsHint={["Risk", "Strategy", "Plan", "Cost", "Status", "Updated"]} emptyTitle="No treatments recorded yet." what="Every recorded treatment and its workflow status." />
      </div>
    </>
  );
}
