import { useMemo } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Crosshair, ListOrdered } from "lucide-react";
import type { AssetProfile } from "../../../api/grc";
import { useGrcAssets, useRedRecon } from "../../../api/hooks";
import { useConfig } from "../../../config/ConfigContext";
import { Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, Tag, Toolbar } from "../../../design-system";
import { RedGate, RunPicker, RunsState, short, useSelectedRun } from "../shared";
import s from "../red.module.css";

type Row = { rank: number; asset_id: string; status: string; error?: string | null; endpoints?: number | null; target?: string; profile?: AssetProfile };

export default function TargetsPage() {
  return (
    <>
      <PageHeader title="Target Prioritization" subtitle="Assets in scope, ranked in the order Red attacks them." srs={["M02-01", "M01-02"]} />
      <RedGate>
        <Targets />
      </RedGate>
    </>
  );
}

function Targets() {
  const sel = useSelectedRun();
  const c = useConfig();
  const recon = useRedRecon(sel.selected?.run_id);
  const assets = useGrcAssets();
  const profiles = useMemo(() => new Map((assets.data ?? []).map((a) => [a.asset_id, a])), [assets.data]);

  const rows: Row[] = useMemo(() => {
    const byAsset = new Map((recon.data?.assets ?? []).map((a) => [a.asset_id, a]));
    return (recon.data?.summary?.targets ?? []).map((t) => ({
      ...t,
      target: byAsset.get(t.asset_id)?.report?.target ?? byAsset.get(t.asset_id)?.asm?.target,
      profile: profiles.get(t.asset_id),
    }));
  }, [recon.data, profiles]);

  const columns = useMemo<ColumnDef<Row, any>[]>(
    () => [
      { header: "Rank", accessorKey: "rank", meta: { numeric: true }, cell: (x) => <b>#{x.getValue()}</b> },
      { header: "Asset", accessorKey: "asset_id", cell: (x) => <span className="mono" style={{ whiteSpace: "nowrap" }} title={x.getValue()}>{short(x.getValue(), 13)}</span> },
      { header: "Target URL", accessorKey: "target", cell: (x) => <span className="mono dim">{x.getValue() ?? "—"}</span> },
      {
        id: "tier", header: "Tier", accessorFn: (r) => r.profile?.criticality_tier ?? null,
        cell: (x) => (x.getValue() ? <Pill tone={x.getValue() <= 2 ? "high" : "slate"}>Tier {x.getValue()}</Pill> : <span className="faint" title="API-01 is read in integrated mode">—</span>),
      },
      { id: "std", header: "Standards", accessorFn: (r) => r.profile?.applicable_standards.length ?? null, cell: (x) => x.row.original.profile ? x.row.original.profile.applicable_standards.map((t) => <Tag key={t}>{t}</Tag>) : <span className="faint">—</span> },
      { id: "mtd", header: "MTD", meta: { numeric: true }, accessorFn: (r) => r.profile?.mtd_minutes ?? null, cell: (x) => (x.getValue() != null ? `${x.getValue()} min` : "—") },
      { header: "Recon", accessorKey: "status", cell: (x) => <Pill tone={x.getValue() === "completed" ? "ok" : "bad"}>{x.getValue()}</Pill> },
      { header: "Endpoints", accessorKey: "endpoints", meta: { numeric: true }, cell: (x) => x.getValue() ?? "—" },
    ],
    [],
  );

  const gate = <RunsState sel={sel} what="The target plan" />;
  if (!sel.selected) return gate;
  const skipped = recon.data?.summary?.skipped ?? [];

  return (
    <div className={s.stack}>
      <Toolbar>
        <RunPicker sel={sel} />
        <span style={{ flex: 1 }} />
        <span className="dim" style={{ fontSize: 12 }}>
          Asset profiles: {c.mode === "integrated" ? (assets.isError ? "API-01 unavailable" : `API-01 (${assets.data?.length ?? 0})`) : "Red's standalone fixture (tier columns need integrated mode)"}
        </span>
      </Toolbar>
      <div className={s.wide}>
        <Card title="Ranked targets" icon={<ListOrdered />} subtitle={recon.data?.summary?.exercise_run_id ? `exercise ${recon.data.summary.exercise_run_id}` : undefined} flush>
          {recon.isPending ? <Loading /> : recon.isError ? <ErrorState error={recon.error} /> : (
            <DataTable data={rows} columns={columns} initialSort={[{ id: "rank", desc: false }]} empty={<EmptyState title="No ranked targets in this run" compact />} />
          )}
        </Card>
        <div className={s.stack}>
          <Card title="Ranking rule" icon={<Crosshair />}>
            <ol className={s.note} style={{ paddingLeft: 18, margin: 0 }}>
              <li><b>Criticality tier</b> ascending: tier 1 is the most critical (GRC is authoritative).</li>
              <li><b>Regulatory exposure</b> descending: number of distinct applicable standards.</li>
              <li><b>MTD</b> ascending: less tolerable downtime first.</li>
              <li><b>asset_id</b>, so equal assets keep a stable order.</li>
            </ol>
            <p className={s.note} style={{ marginTop: 10 }}>An asset whose <code>ip_or_url</code> names no scheme is skipped, never guessed. Every target passes the scope guard first.</p>
          </Card>
          <Card title="Skipped" subtitle={`${skipped.length}`}>
            {skipped.length === 0 ? <p className={s.note}>No asset was skipped in this run.</p> : skipped.map((k, i) => (
              <div key={i} style={{ display: "flex", gap: 8, padding: "4px 0" }}>
                <span className="mono">{k.asset_id ?? "?"}</span>
                <Pill tone="warn">{k.reason ?? "skipped"}</Pill>
              </div>
            ))}
          </Card>
        </div>
      </div>
    </div>
  );
}
