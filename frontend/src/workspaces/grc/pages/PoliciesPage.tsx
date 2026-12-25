import { useState } from "react";
import { Network } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { CORE_FRAMEWORKS } from "../../../api/ports/contracts";
import type { PolicyRow } from "../../../api/grc-read";
import { Card, PageHeader, Select } from "../../../design-system";
import { parseControlIds } from "../derive";
import { Field, GrcBanner, inputClass, PortSubmit, PortTag } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import s from "../grc.module.css";

const POLICY_COLS: ColumnDef<PolicyRow, any>[] = [
  { header: "Tier", accessorKey: "level" },
  { header: "Title", accessorKey: "title" },
  { header: "Owner", id: "owner", accessorFn: (p) => p.owner ?? "—" },
  { header: "Status", accessorKey: "status" },
  { header: "Version", id: "version", accessorFn: (p) => (p.current_version != null ? String(p.current_version) : "—") },
  { header: "Origin", id: "origin", accessorFn: (p) => p.origin ?? "—" },
];

const TIERS = [
  { n: 1, name: "Executive Governance Policy", who: "Board / CISO", what: "Intent, scope and accountability: why the organisation controls this risk." },
  { n: 2, name: "Tactical Control Standard", who: "Security architecture", what: "Measurable requirements that implement the policy, traced to framework controls." },
  { n: 3, name: "Operational Procedure (SOP)", who: "Operations / SOC", what: "Step-by-step actions that satisfy the standard, with the evidence each step produces." },
];

export default function PoliciesPage() {
  const [fw, setFw] = useState<string>(CORE_FRAMEWORKS[0]);
  const [controls, setControls] = useState("");
  const ids = parseControlIds(controls);
  const policies = useGrcRead<PolicyRow[]>("grc.policies", "list", (a) => a.policies());
  return (
    <>
      <PageHeader title="Policy Hierarchy" subtitle="Traceable documentation in three tiers: Policy → Standard → SOP, each linked to the controls it implements." srs={["M08-03"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.wide}>
          <Card title="The three tiers" icon={<Network />}>
            <div className={s.stack} style={{ gap: 12 }}>
              {TIERS.map((t) => (
                <div key={t.n} className={s.tier}>
                  <span className={s.tierNum}>{t.n}</span>
                  <div><b>{t.name}</b> <span className="dim" style={{ fontSize: 12 }}>· {t.who}</span><p className={s.note}>{t.what}</p></div>
                </div>
              ))}
            </div>
          </Card>
          <Card title="Generate a hierarchy" actions={<PortTag port="grc.policies" />}>
            <div className={s.stack} style={{ gap: 12 }}>
              <Select label="Framework" value={fw} onChange={setFw} options={CORE_FRAMEWORKS.map((f) => ({ value: f, label: f }))} />
              <Field label="Controls to cover" hint={ids.length ? `${ids.length} control(s): ${ids.slice(0, 6).join(", ")}${ids.length > 6 ? "…" : ""}` : "comma or space separated, e.g. A.5.1 A.8.2"}>
                <textarea className={inputClass()} value={controls} onChange={(e) => setControls(e.target.value)} />
              </Field>
            </div>
            <PortSubmit port="grc.policies" label="Generate Policy → Standard → SOP" valid={ids.length > 0} />
          </Card>
        </div>
        <LivePortTable port="grc.policies" title="Document tree" query={policies} columns={POLICY_COLS} columnsHint={["Tier", "Title", "Parent", "Controls", "Version", "Updated"]} emptyTitle="No policies generated yet." what="The generated tree: each policy expands to its standards and each standard to its SOPs, with the controls each one cites." />
      </div>
    </>
  );
}
