import { useState } from "react";
import { Building2, FileSearch, Timer } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { SITE_TYPES } from "../../../api/ports/contracts";
import type { BiaRow } from "../../../api/grc-read";
import { useGrcAssets } from "../../../api/hooks";
import { Card, PageHeader, Pill } from "../../../design-system";
import { validateBia, type BiaInput } from "../derive";
import { Field, FilePick, GrcBanner, inputClass, PortCard, PortSubmit, PortTag } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import s from "../grc.module.css";

const BIA_COLS: ColumnDef<BiaRow, any>[] = [
  { header: "Process", accessorKey: "process_name" },
  { header: "BIA", id: "bia", accessorFn: (b) => b.bia_id.slice(0, 8) },
  { header: "Status", accessorKey: "status" },
];

const SITES: Record<(typeof SITE_TYPES)[number], string> = {
  Cold: "Space and power only; days to resume. Lowest cost.",
  Warm: "Hardware in place, data restored on activation; hours to a day.",
  Hot: "Running, synchronised systems; minutes to hours.",
  Mirrored: "Active-active copy; near-zero downtime. Highest cost.",
  Shared: "Reciprocal or third-party capacity shared with others.",
};

export default function ContinuityPage() {
  const assets = useGrcAssets();
  const bia = useGrcRead<BiaRow[]>("grc.bia", "list", (a) => a.bia());
  const [asset, setAsset] = useState("");
  const [v, setV] = useState<BiaInput>({ rto: "", wrt: "", mtd: "", rpo: "" });
  const [sla, setSla] = useState<File | null>(null);
  const [slaErr, setSlaErr] = useState<string | null>(null);
  const touched = Object.values(v).some((x) => x !== "");
  const r = validateBia(v);
  const set = (k: keyof BiaInput) => (e: React.ChangeEvent<HTMLInputElement>) => setV({ ...v, [k]: e.target.value });
  const pick = (id: string) => {
    setAsset(id);
    const a = assets.data?.find((x) => x.asset_id === id);
    if (a) setV((o) => ({ ...o, mtd: String(a.mtd_minutes), rpo: String(a.rpo_minutes) }));
  };
  const err = (k: keyof BiaInput) => (touched && v[k] !== "" ? r.errors[k] ?? null : null);
  return (
    <>
      <PageHeader title="BIA & Continuity" subtitle="RTO + WRT ≤ MTD as a hard invariant, RPO tracked on its own, off-site recommendations and SLA clause auditing." srs={["M12-01", "M12-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.wide}>
          <Card title="BIA timeline validator (M12-01)" icon={<Timer />} actions={<PortTag port="grc.bia" />}>
            {assets.data && assets.data.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <Field label="Asset (API-01)" hint="fills MTD and RPO from GRC's asset profile">
                  <select className={inputClass()} value={asset} onChange={(e) => pick(e.target.value)}>
                    <option value="">—</option>
                    {assets.data.map((a) => <option key={a.asset_id} value={a.asset_id}>{a.hostname} (tier {a.criticality_tier})</option>)}
                  </select>
                </Field>
              </div>
            )}
            <div className={s.formRow}>
              <Field label="RTO (min)" hint="recovery time" error={err("rto")}><input className={inputClass(!!err("rto"))} inputMode="numeric" value={v.rto} onChange={set("rto")} /></Field>
              <Field label="WRT (min)" hint="work recovery time" error={err("wrt")}><input className={inputClass(!!err("wrt"))} inputMode="numeric" value={v.wrt} onChange={set("wrt")} /></Field>
              <Field label="MTD (min)" hint="max tolerable downtime" error={err("mtd")}><input className={inputClass(!!err("mtd"))} inputMode="numeric" value={v.mtd} onChange={set("mtd")} /></Field>
              <Field label="RPO (min)" hint="max backward data loss" error={err("rpo")}><input className={inputClass(!!err("rpo"))} inputMode="numeric" value={v.rpo} onChange={set("rpo")} /></Field>
            </div>
            <div style={{ marginTop: 12 }}>
              {!touched ? (
                <span className="dim" style={{ fontSize: 12.5 }}>Enter the four values; the invariant is checked as you type.</span>
              ) : r.ok && r.values ? (
                <Pill tone="ok" dot>Valid: RTO + WRT = {r.values.rto + r.values.wrt} ≤ MTD = {r.values.mtd} min · RPO {r.values.rpo} min tracked separately</Pill>
              ) : r.errors.invariant ? (
                <Pill tone="bad" dot>Rejected: {r.errors.invariant}</Pill>
              ) : (
                <Pill tone="warn">Incomplete or invalid values</Pill>
              )}
            </div>
            <PortSubmit port="grc.bia" label="Save BIA entry" valid={r.ok} />
          </Card>
          <Card title="Recovery site types (M12-02)" icon={<Building2 />}>
            <div className={s.stack} style={{ gap: 8 }}>
              {SITE_TYPES.map((t) => <div key={t}><b>{t}</b> <span className="dim" style={{ fontSize: 12.5 }}>— {SITES[t]}</span></div>)}
            </div>
          </Card>
        </div>
        <LivePortTable port="grc.bia" title="BIA register" query={bia} columns={BIA_COLS} columnsHint={["Asset", "RTO", "WRT", "MTD", "Slack (MTD − RTO − WRT)", "RPO", "Updated"]} emptyTitle="No BIA entries recorded yet." what="Every validated BIA entry; GRC refuses any entry that breaks the invariant." />
        <div className={s.grid2}>
          <PortCard port="grc.continuity" title="Off-site recommendations" columns={["Asset", "Recommended site", "Why", "Est. cost"]} what="GRC recommends Cold, Warm, Hot, Mirrored or Shared per asset from its MTD and the budget." />
          <Card title="Vendor SLA auditor (M12-02)" icon={<FileSearch />} actions={<PortTag port="grc.continuity" />}>
            <FilePick accept=".pdf,.docx,.txt" label="Vendor SLA document" maxMb={15} onFile={(f, e) => { setSla(f); setSlaErr(e); }} />
            {slaErr && <span className="mono" style={{ color: "var(--bad)", fontSize: 12 }}>{slaErr}</span>}
            {sla && <div className="mono dim" style={{ fontSize: 12, marginTop: 8 }}>{sla.name} (kept in this browser)</div>}
            <p className={s.note} style={{ marginTop: 10 }}>GRC flags vague uptime language and unenforceable or missing penalty clauses, quoting each clause.</p>
            <PortSubmit port="grc.continuity" label="Audit SLA" valid={!!sla} />
          </Card>
        </div>
      </div>
    </>
  );
}
