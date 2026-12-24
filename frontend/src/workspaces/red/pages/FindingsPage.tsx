import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Download, FileWarning } from "lucide-react";
import { Button, Card, DataTable, EmptyState, ErrorState, Loading, PageHeader, Pill, SeverityPill, Stat, Stats, Tabs, downloadJson } from "../../../design-system";
import { cvssBand, dayTime } from "../../../shared/derive";
import { sarifBundle, type FindingRow } from "../derive";
import { FindingDrawer, stripRow } from "../FindingDrawer";
import { RedGate } from "../shared";
import { HISTORY_WINDOW, useRedHistory } from "../useRedHistory";
import s from "../red.module.css";

type View = "queued" | "rejected";

export default function FindingsPage() {
  return (
    <>
      <PageHeader title="Findings & Evidence" subtitle={`Verified findings (Finding v1.0) from the last ${HISTORY_WINDOW} completed campaigns, each with its replayable PoC.`} srs={["M04-04", "M01-04"]} />
      <RedGate>
        <Findings />
      </RedGate>
    </>
  );
}

function Findings() {
  const h = useRedHistory();
  const [view, setView] = useState<View>("queued");
  const [open, setOpen] = useState<FindingRow | null>(null);
  const rows = useMemo(() => h.rows.filter((r) => r.export_state === view), [h.rows, view]);
  const queued = h.rows.filter((r) => r.export_state === "queued");

  const columns = useMemo<ColumnDef<FindingRow, any>[]>(
    () => [
      { header: "Severity", id: "sev", accessorKey: "cvss_score", cell: (c) => { const b = cvssBand(c.getValue()); return b === "none" ? <span className="dim">none</span> : <SeverityPill severity={b} />; } },
      { header: "CVSS", accessorKey: "cvss_score", meta: { numeric: true }, cell: (c) => <b>{(c.getValue() as number).toFixed(1)}</b> },
      { header: "Title", accessorKey: "title" },
      { header: "CWE", accessorKey: "cwe", cell: (c) => <span className="mono">{c.getValue()}</span> },
      { header: "ATT&CK", accessorKey: "mitre_attack_id", cell: (c) => <span className="mono">{c.getValue()}</span> },
      { id: "evidence", header: "Evidence", accessorFn: (f) => f.evidence.type, cell: (c) => <Pill tone="info">{c.getValue()}</Pill> },
      { id: "chain", header: "Chain", meta: { numeric: true }, accessorFn: (f) => f.chain_steps.length, cell: (c) => (c.getValue() > 1 ? `${c.getValue()} steps` : "—") },
      { header: "Run", accessorKey: "run_id", cell: (c) => <span className="mono dim">{c.getValue()}</span> },
      { header: "Detected", accessorKey: "detected_at", cell: (c) => <span className="mono dim">{dayTime(c.getValue())}</span> },
    ],
    [],
  );

  if (h.runs.isPending || h.findings.pending) return <Loading />;
  const max = queued.reduce((m, f) => Math.max(m, f.cvss_score), 0);

  return (
    <div className={s.stack}>
      <Card title="Summary" icon={<FileWarning />} actions={
        <>
          <Button icon={<Download />} disabled={!rows.length} onClick={() => downloadJson(`findings-${view}.json`, rows.map(stripRow))}>JSON</Button>
          <Button icon={<Download />} disabled={!rows.length} onClick={() => downloadJson(`findings-${view}.sarif`, sarifBundle(rows))}>SARIF 2.1.0</Button>
        </>
      }>
        <Stats>
          <Stat label="Verified findings" value={queued.length} hint={`${h.doneIds.length} runs read`} />
          <Stat label="Highest CVSS" value={queued.length ? max.toFixed(1) : "—"} />
          <Stat label="Chained" value={queued.filter((f) => f.chain_steps.length > 1).length} />
          <Stat label="Rejected by GRC" value={h.rows.length - queued.length} />
        </Stats>
      </Card>
      {h.findings.errors.length > 0 && (
        <ErrorState error={new Error(`${h.findings.errors.length} run(s) returned findings that do not match Finding v1.0 (e.g. run ${h.findings.errors[0]!.run_id}: ${String((h.findings.errors[0]!.error as Error).message)}). They are not shown.`)} compact />
      )}
      <Card flush>
        <div style={{ padding: "4px 16px 0" }}>
          <Tabs value={view} onChange={setView} tabs={[{ id: "queued", label: "Verified · awaiting GRC", count: queued.length }, { id: "rejected", label: "Rejected by GRC", count: h.rows.length - queued.length }]} />
        </div>
        <DataTable
          data={rows}
          columns={columns}
          initialSort={[{ id: "sev", desc: true }]}
          onRowClick={setOpen}
          empty={
            <EmptyState title={view === "queued" ? "No verified findings" : "Nothing rejected"} compact>
              {view === "queued" ? "No hypothesis in the recorded runs passed PoC replay. Discarded hypotheses and weaknesses are on the Verification Gate page; they are never shown as findings." : "GRC has not rejected any exported finding."}
            </EmptyState>
          }
        />
      </Card>
      {open && <FindingDrawer f={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
