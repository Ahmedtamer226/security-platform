import { Stamp } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { ApprovalRow } from "../../../api/grc-read";
import { useConfig } from "../../../config/ConfigContext";
import { Card, PageHeader, Pill } from "../../../design-system";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { APPROVAL_FLOWS } from "../flows";
import s from "../grc.module.css";

const APPROVAL_COLS: ColumnDef<ApprovalRow, any>[] = [
  { header: "Item", accessorKey: "title" },
  { header: "Type", accessorKey: "request_type" },
  { header: "Status", accessorKey: "status" },
  { header: "Requested by", accessorKey: "requested_by" },
  { header: "Requested", id: "requested_at", accessorFn: (r) => r.requested_at },
];

export default function ApprovalsPage() {
  const c = useConfig();
  const approvals = useGrcRead<ApprovalRow[]>("grc.approvals", "list", (a) => a.approvals());
  return (
    <>
      <PageHeader title="CISO Approvals" subtitle="Risk acceptances and policy exceptions stay locked in PENDING_CISO_APPROVAL until an authorised Risk Owner/CISO records a signed rationale." srs={["M11-03"]} />
      <div className={s.stack}>
        <GrcBanner />
        <LivePortTable port="grc.approvals" title="Pending sign-off" icon={<Stamp />} query={approvals} columns={APPROVAL_COLS} columnsHint={["Item", "Type", "Risk", "Requested by", "Requested", "Status"]} emptyTitle="No approval requests in the queue." what={<>Every decision in <span className="mono">PENDING_CISO_APPROVAL</span>. Nothing leaves this state without a signed rationale.</>} />
        <div className={s.wide}>
          <Workflows title="CISO decisions" flows={APPROVAL_FLOWS} />
          <Card title="Who can sign">
            <p className={s.note}>GRC checks that the signer holds the Risk Owner/CISO role and stores the signature with the rationale and time. <Pill>{c.userName}</Pill> is the name set for this browser.</p>
            <p className={s.note} style={{ marginTop: 10 }}>The workspace switcher in the top bar only filters menus; it grants no authority. Role-based access control is bonus scope E04.</p>
          </Card>
        </div>
      </div>
    </>
  );
}
