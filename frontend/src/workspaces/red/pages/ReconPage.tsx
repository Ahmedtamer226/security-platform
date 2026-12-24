import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Cookie, FileInput, KeyRound, Radar } from "lucide-react";
import type { Endpoint } from "../../../api/red";
import { useRedRecon } from "../../../api/hooks";
import { Card, DataTable, EmptyState, ErrorState, KeyValue, Loading, PageHeader, Pill, Select, Stat, Stats, Tag, Toolbar, downloadJson } from "../../../design-system";
import { Button } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { RedGate, RunPicker, RunsState, useSelectedRun } from "../shared";
import s from "../red.module.css";

const METHOD_TONE: Record<string, "info" | "ok" | "warn" | "bad" | "slate"> = { GET: "info", POST: "ok", PUT: "warn", PATCH: "warn", DELETE: "bad" };

export default function ReconPage() {
  return (
    <>
      <PageHeader title="Recon & Attack Surface" subtitle="The Attack Surface Map each target produced: endpoints, forms, cookies and session model, with provenance." srs={["M02-01"]} />
      <RedGate>
        <Recon />
      </RedGate>
    </>
  );
}

function Recon() {
  const sel = useSelectedRun();
  const recon = useRedRecon(sel.selected?.run_id);
  const [assetId, setAssetId] = useState<string>("");
  const assets = recon.data?.assets ?? [];
  const current = assets.find((a) => a.asset_id === assetId) ?? assets[0];
  const asm = current?.asm ?? null;
  const report = current?.report ?? null;
  const provenance = useMemo(() => new Map((report?.provenance ?? []).map((p) => [String((p as { endpoint_id?: string }).endpoint_id), p.sources])), [report]);

  const columns = useMemo<ColumnDef<Endpoint, any>[]>(
    () => [
      { header: "ID", accessorKey: "id", cell: (c) => <span className="mono dim">{c.getValue()}</span> },
      { header: "Method", accessorKey: "method", cell: (c) => <Pill tone={METHOD_TONE[c.getValue()] ?? "slate"}>{c.getValue()}</Pill> },
      { header: "URL", accessorKey: "url", cell: (c) => <span className="mono" style={{ wordBreak: "break-all" }}>{c.getValue()}</span> },
      { header: "Auth", accessorKey: "auth_required", cell: (c) => (c.getValue() ? <Pill tone="warn">required</Pill> : <span className="dim">no</span>) },
      { id: "params", header: "Params", accessorFn: (e) => e.params.length, meta: { numeric: true }, cell: (c) => <span title={c.row.original.params.map((p) => p.name).join(", ")}>{c.getValue()}</span> },
      { header: "Type", accessorKey: "content_type", cell: (c) => <span className="dim">{c.getValue() ?? "—"}</span> },
      { id: "src", header: "Sources", accessorFn: (e) => (provenance.get(e.id) ?? [e.source]).join(","), cell: (c) => (provenance.get(c.row.original.id) ?? [c.row.original.source]).map((x) => <Tag key={x}>{x}</Tag>) },
    ],
    [provenance],
  );

  if (!sel.selected) return <RunsState sel={sel} what="The attack surface map" />;

  return (
    <div className={s.stack}>
      <Toolbar>
        <RunPicker sel={sel} />
        {assets.length > 1 && current && (
          <Select label="Target" value={current.asset_id} onChange={setAssetId} options={assets.map((a) => ({ value: a.asset_id, label: a.asset_id }))} />
        )}
        <span style={{ flex: 1 }} />
        {asm && <Button onClick={() => downloadJson(`asm-${sel.selected!.run_id}-${current!.asset_id}.json`, asm)}>Export ASM JSON</Button>}
      </Toolbar>
      {recon.isPending ? <Loading /> : recon.isError ? <ErrorState error={recon.error} /> : !current ? (
        <EmptyState title="This run has no recon output" />
      ) : (
        <>
          <Card title={<span className="mono">{report?.target ?? asm?.target ?? current.asset_id}</span>} icon={<Radar />} actions={<Pill tone={current.status === "completed" ? "ok" : "bad"}>{current.status ?? "—"}</Pill>}>
            <Stats>
              <Stat label="Endpoints" value={asm?.endpoints.length ?? "—"} />
              <Stat label="Forms" value={asm?.forms.length ?? "—"} />
              <Stat label="Cookies" value={asm?.cookies.length ?? "—"} />
              <Stat label="Pages fetched" value={report?.crawl?.fetched ?? "—"} hint={`${report?.crawl?.failed ?? 0} failed · ${report?.crawl?.offsite ?? 0} off-site`} />
              <Stat label="OpenAPI probes" value={report?.openapi_fetch?.candidates ?? "—"} hint={`${report?.openapi_fetch?.documents ?? 0} documents found`} />
              <Stat label="Conflicts" value={report?.conflicts.length ?? 0} hint={`${report?.excluded.length ?? 0} excluded`} />
            </Stats>
            {report?.error && <p className={s.note} style={{ color: "var(--bad)", marginTop: 10 }}>{report.error}</p>}
          </Card>
          <Card title="Endpoints" subtitle={asm ? `ASM ${asm.asm_version ?? ""} · generated ${dayTime(asm.generated_at)} · sources ${asm.sources_used.join(", ") || "—"}` : undefined} flush>
            <DataTable data={asm?.endpoints ?? []} columns={columns} empty={<EmptyState title="No endpoints discovered" compact />} />
          </Card>
          <div className={s.grid3}>
            <Card title="Session model" icon={<KeyRound />}>
              {asm?.session ? (
                <KeyValue rows={[["Auth type", <Pill tone="info">{asm.session.auth_type}</Pill>], ["Login endpoint", <span className="mono">{asm.session.login_endpoint ?? "—"}</span>], ["Token location", <span className="mono">{asm.session.token_location ?? "—"}</span>]]} />
              ) : <p className={s.note}>No session mechanism detected.</p>}
            </Card>
            <Card title="Forms" icon={<FileInput />} subtitle={`${asm?.forms.length ?? 0}`}>
              {asm?.forms.length ? asm.forms.map((f) => (
                <div key={f.id} style={{ padding: "4px 0" }}><Pill>{f.method}</Pill> <span className="mono">{f.action}</span> <span className="dim">{f.fields.join(", ")}</span></div>
              )) : <p className={s.note}>No HTML forms on this target.</p>}
            </Card>
            <Card title="Cookies" icon={<Cookie />} subtitle={`${asm?.cookies.length ?? 0}`}>
              {asm?.cookies.length ? asm.cookies.map((k) => (
                <div key={k.name} style={{ padding: "4px 0", display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <span className="mono">{k.name}</span>
                  <Pill tone={k.http_only ? "ok" : "warn"}>{k.http_only ? "HttpOnly" : "no HttpOnly"}</Pill>
                  <Pill tone={k.secure ? "ok" : "warn"}>{k.secure ? "Secure" : "not Secure"}</Pill>
                  {k.same_site && <Pill>SameSite={k.same_site}</Pill>}
                </div>
              )) : <p className={s.note}>No cookies were set during recon.</p>}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
