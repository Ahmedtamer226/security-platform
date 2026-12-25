import { useState } from "react";
import { Stamp } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { ApprovalRow } from "../../../api/grc-read";
import { useConfig } from "../../../config/ConfigContext";
import { Card, PageHeader, Pill, Select } from "../../../design-system";
import { Field, GrcBanner, inputClass, PortSubmit, PortTag } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import s from "../grc.module.css";

const MIN_RATIONALE = 30;

const APPROVAL_COLS: ColumnDef<ApprovalRow, any>[] = [
  { header: "Item", accessorKey: "title" },
  { header: "Type", accessorKey: "request_type" },
  { header: "Status", accessorKey: "status" },
  { header: "Requested by", accessorKey: "requested_by" },
  { header: "Requested", id: "requested_at", accessorFn: (r) => r.requested_at },
];

export default function ApprovalsPage() {
  const c = useConfig();
  const [id, setId] = useState("");
  const [decision, setDecision] = useState<"APPROVED" | "REJECTED">("APPROVED");
  const [rationale, setRationale] = useState("");
  const [confirm, setConfirm] = useState(false);
  const short = rationale.trim().length < MIN_RATIONALE;
  const valid = id.trim() !== "" && !short && confirm;
  const approvals = useGrcRead<ApprovalRow[]>("grc.approvals", "list", (a) => a.approvals());
  return (
    <>
      <PageHeader title="CISO Approvals" subtitle="Risk acceptances and policy exceptions stay locked in PENDING_CISO_APPROVAL until an authorised Risk Owner/CISO records a signed rationale." srs={["M11-03"]} />
      <div className={s.stack}>
        <GrcBanner />
        <LivePortTable port="grc.approvals" title="Pending sign-off" icon={<Stamp />} query={approvals} columns={APPROVAL_COLS} columnsHint={["Item", "Type", "Risk", "Requested by", "Requested", "Status"]} emptyTitle="No approval requests in the queue." what={<>Every decision in <span className="mono">PENDING_CISO_APPROVAL</span>. Nothing leaves this state without a signed rationale.</>} />
        <div className={s.wide}>
          <Card title="Record a signed decision" actions={<PortTag port="grc.approvals" />}>
            <div className={s.stack} style={{ gap: 12 }}>
              <Field label="Approval ID"><input className={inputClass()} value={id} onChange={(e) => setId(e.target.value)} /></Field>
              <Select label="Decision" value={decision} onChange={setDecision} options={[{ value: "APPROVED", label: "Approve" }, { value: "REJECTED", label: "Reject" }]} />
              <Field label="Rationale" hint={`${rationale.trim().length}/${MIN_RATIONALE} characters minimum`} error={rationale && short ? `At least ${MIN_RATIONALE} characters: say why the residual risk is acceptable or not` : null}>
                <textarea className={inputClass(!!rationale && short)} value={rationale} onChange={(e) => setRationale(e.target.value)} />
              </Field>
              <label className={s.check}>
                <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
                I am the accountable Risk Owner/CISO and sign this decision as <b>{c.userName}</b>
              </label>
            </div>
            <PortSubmit port="grc.approvals" label={decision === "APPROVED" ? "Sign approval" : "Sign rejection"} valid={valid} />
          </Card>
          <Card title="Who can sign">
            <p className={s.note}>GRC checks that the signer holds the Risk Owner/CISO role and stores the signature with the rationale and time. <Pill>{c.userName}</Pill> is the name set for this browser.</p>
            <p className={s.note} style={{ marginTop: 10 }}>The workspace switcher in the top bar only filters menus; it grants no authority. Role-based access control is bonus scope E04.</p>
          </Card>
        </div>
      </div>
    </>
  );
}
