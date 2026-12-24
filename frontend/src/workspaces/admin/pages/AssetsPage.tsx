import { useMemo } from "react";
import { createColumnHelper } from "@tanstack/react-table";
import { Boxes } from "lucide-react";
import type { AssetProfile } from "../../../api/grc";
import { useBlueAlerts, useBlueIncidents, useGrcAssets } from "../../../api/hooks";
import { useConfig } from "../../../config/ConfigContext";
import { Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, Tag } from "../../../design-system";
import { useEvidence } from "../../../shared/useEvidence";
import { observedAssets, type ObservedAsset } from "../derive";
import s from "../admin.module.css";

const tierTone = (t: number | null) => (t === 1 ? "critical" : t === 2 ? "high" : t === 3 ? "medium" : t === 4 ? "low" : "slate");

const g = createColumnHelper<AssetProfile>();
const grcCols = [
  g.accessor("hostname", { header: "Hostname", cell: (c) => <b>{c.getValue()}</b> }),
  g.accessor("asset_id", { header: "Asset ID", cell: (c) => <span className="mono dim">{c.getValue().slice(0, 13)}</span> }),
  g.accessor("ip_or_url", { header: "IP / URL", cell: (c) => <span className="mono">{c.getValue()}</span> }),
  g.accessor("criticality_tier", { header: "Tier", cell: (c) => <Pill tone={tierTone(c.getValue())}>Tier {c.getValue()}</Pill> }),
  g.accessor("mtd_minutes", { header: "MTD (min)", meta: { numeric: true } }),
  g.accessor("rpo_minutes", { header: "RPO (min)", meta: { numeric: true } }),
  g.accessor("applicable_standards", { header: "Standards", enableSorting: false, cell: (c) => c.getValue().map((x) => <Tag key={x}>{x}</Tag>) }),
];

const o = createColumnHelper<ObservedAsset>();
const obsCols = [
  o.accessor((r) => r.hostname ?? "", { id: "hostname", header: "Hostname", cell: (c) => <b>{c.getValue() || "—"}</b> }),
  o.accessor("asset_id", { header: "Asset ID", cell: (c) => <span className="mono dim">{c.getValue().slice(0, 13)}</span> }),
  o.accessor((r) => r.tier ?? 9, { id: "tier", header: "Tier", cell: (c) => (c.row.original.tier ? <Pill tone={tierTone(c.row.original.tier)}>Tier {c.row.original.tier}</Pill> : "—") }),
  o.accessor("alerts", { header: "Blue alerts", meta: { numeric: true } }),
  o.accessor("incidents", { header: "Blue incidents", meta: { numeric: true } }),
  o.accessor("findings", { header: "Red findings", meta: { numeric: true } }),
];

export default function AssetsPage() {
  const c = useConfig();
  const grc = useGrcAssets();
  const alerts = useBlueAlerts();
  const incidents = useBlueIncidents();
  const ev = useEvidence();
  const observed = useMemo(
    () => observedAssets(alerts.data ?? [], incidents.data ?? [], ev.red.findings.map((f) => f.asset_id)),
    [alerts.data, incidents.data, ev.red.findings],
  );
  return (
    <>
      <PageHeader title="Asset Registry" subtitle="The synthetic enterprise: assets, criticality tiers 1–4, MTD/RPO and applicable standards, served by GRC as API-01." srs={["M01-01", "M01-02"]} />
      <div className={s.stack}>
        {c.mode === "integrated" && (
          <Card title="API-01 asset profiles" icon={<Boxes />} subtitle="GET /api/v1/assets/profile · live" flush>
            {grc.isPending ? <div style={{ padding: 14 }}><Loading compact /></div> : grc.isError ? <div style={{ padding: 14 }}><ErrorState error={grc.error} /></div> : (
              <DataTable data={grc.data ?? []} columns={grcCols} initialSort={[{ id: "criticality_tier", desc: false }]} empty={<EmptyState compact title="GRC returned no assets" />} />
            )}
          </Card>
        )}
        <Card title="Assets in live Red and Blue data" icon={<Boxes />} subtitle={c.mode === "standalone" ? "standalone: GRC is not called" : "cross-check against API-01"} flush>
          {alerts.isPending && ev.red.pending ? <div style={{ padding: 14 }}><Loading compact /></div> : (
            <DataTable data={observed} columns={obsCols} initialSort={[{ id: "tier", desc: false }]} empty={<EmptyState compact title="No asset referenced yet" />} />
          )}
          <p className={s.note} style={{ padding: "10px 14px" }}>
            Every asset Blue alerted or opened an incident on, and every asset Red verified a finding against. Assets with no activity are not listed here
            {c.mode === "standalone" ? "; the full registry appears in integrated mode from API-01." : "."}
          </p>
        </Card>
      </div>
    </>
  );
}
