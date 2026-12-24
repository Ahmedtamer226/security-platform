import { useState } from "react";
import { BrainCog, Workflow } from "lucide-react";
import { Card, EmptyState, Loading, PageHeader, Pill, Tag } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import type { FindingRow } from "../derive";
import { FindingDrawer } from "../FindingDrawer";
import { NotExposed, RedGate } from "../shared";
import { useRedHistory } from "../useRedHistory";
import s from "../red.module.css";

export default function ChainsPage() {
  return (
    <>
      <PageHeader title="Chains & Memory" subtitle="Multi-step attack chains carried by verified findings, and the session memory behind them." srs={["M03-01", "M03-02", "M03-03"]} />
      <RedGate>
        <Chains />
      </RedGate>
    </>
  );
}

function Chains() {
  const h = useRedHistory();
  const [open, setOpen] = useState<FindingRow | null>(null);
  if (h.runs.isPending || h.findings.pending) return <Loading />;
  const chains = h.rows.filter((f) => f.export_state === "queued" && f.chain_steps.length > 1);
  return (
    <div className={s.stack}>
      <Card title="Verified attack chains" icon={<Workflow />} subtitle={`${chains.length}`}>
        {chains.length === 0 ? (
          <EmptyState title="No verified multi-step chain yet" compact>
            A chain appears here when a finding's <code>chain_steps</code> has more than one step (e.g. login → read another account's basket).
          </EmptyState>
        ) : (
          <div className={s.grid2}>
            {chains.map((f) => (
              <button key={f.finding_id} onClick={() => setOpen(f)} className={s.domain} style={{ textAlign: "left", cursor: "pointer", color: "inherit", font: "inherit" }}>
                <div className={s.domainHead}><h3>{f.title}</h3><span style={{ flex: 1 }} /><Pill tone="ok">verified</Pill></div>
                {[...f.chain_steps].sort((a, b) => a.order - b.order).map((c) => (
                  <div key={c.order} className={s.chainStep}>
                    <span className={s.chainNum}>{c.order}</span>
                    <div>{c.description} {c.mitre_attack_id && <Tag mono>{c.mitre_attack_id}</Tag>}</div>
                  </div>
                ))}
                <span className="dim mono" style={{ fontSize: 12 }}>{f.run_id} · {dayTime(f.detected_at)}</span>
              </button>
            ))}
          </div>
        )}
      </Card>
      <div className={s.grid2}>
        <Card title="Session memory" icon={<BrainCog />} subtitle="M03-02">
          <NotExposed what="Per-run session memory (tokens, accounts, extracted values)" />
        </Card>
        <Card title="Context inspection" icon={<BrainCog />} subtitle="M03-03">
          <NotExposed what="The context the planner saw for each hypothesis" />
        </Card>
      </div>
      {open && <FindingDrawer f={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
