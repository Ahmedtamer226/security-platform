import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { Play, Zap } from "lucide-react";
import type { RunSummary } from "../../../api/red";
import { useRedRun, useRedRunRecords, useRedServices, useStartRun } from "../../../api/hooks";
import {
  Button, Card, DataTable, ErrorState, KeyValue, Loading, PageHeader, Pill, Section, Stepper, Switch, Timeline, useFeedback,
} from "../../../design-system";
import { dayTime, fmtDuration } from "../../../shared/derive";
import { PLAN_RESULT_TEXT, campaignEnd, phaseSteps, planInfo, runDuration } from "../derive";
import { RedGate, RunStatusPill, RunsState, short, useSelectedRun } from "../shared";
import s from "../red.module.css";

const ANY = () => true;
const ACTION_COLOR: Record<string, string> = { "campaign.start": "var(--blue)", plan: "var(--purple)", "engine.run": "var(--red)", "campaign.end": "var(--ok)" };

export default function CampaignsPage() {
  return (
    <>
      <PageHeader
        title="Campaigns"
        subtitle="Launch a live-lab campaign (recon → plan → attack engines → verification) and follow it as it runs."
        srs={["M03-04", "M01-03"]}
      />
      <RedGate>
        <Campaigns />
      </RedGate>
    </>
  );
}

function Campaigns() {
  const sel = useSelectedRun(ANY);
  const fb = useFeedback();
  const start = useStartRun();
  const services = useRedServices();
  const ollama = services.data?.find((x) => x.name === "ollama");
  const [useLlm, setUseLlm] = useState(false);
  const active = (sel.runs.data ?? []).find((r) => ["queued", "recon", "campaign"].includes(r.status));

  const launch = async () => {
    const ok = await fb.confirm({
      title: "Start a live-lab campaign?",
      body: (
        <>
          Red will run recon and the attack engines against the lab targets in <code className="mono">scope.yaml</code> only. The run is recorded in
          the operator audit log. {useLlm ? "The A-03 planner (qwen2.5:3b) will order hypotheses; it is advisory and cannot mark a finding verified." : "The planner runs without the LLM (deterministic order)."}
        </>
      ),
      confirm: "Start campaign",
    });
    if (!ok) return;
    start.mutate(
      { noLlm: !useLlm },
      {
        onSuccess: (r) => {
          fb.toast(`Campaign ${r.run_id} started`, "ok");
          sel.select(r.run_id);
        },
        onError: (e) => fb.toast(`Could not start: ${e.message}`, "error"),
      },
    );
  };

  return (
    <div className={s.stack}>
      <Card title="Launch" icon={<Zap />} subtitle="POST /api/v1/red/runs · live lab only">
        <div style={{ display: "flex", gap: 20, alignItems: "center", flexWrap: "wrap" }}>
          <Switch
            checked={useLlm}
            onChange={setUseLlm}
            disabled={!ollama?.up}
            label="Use the A-03 AI planner"
            hint={ollama?.up ? `Ollama up · ${(ollama.models ?? []).join(", ") || "no model listed"} · advisory ordering only` : "Ollama is not reachable: the deterministic order is used"}
          />
          <span style={{ flex: 1 }} />
          {active && (
            <Pill tone="info" dot>
              {short(active.run_id, 12)} is {active.status}
            </Pill>
          )}
          <Button variant="primary" icon={<Play />} onClick={launch} disabled={start.isPending || !!active}>
            {start.isPending ? "Starting…" : "Start campaign"}
          </Button>
        </div>
      </Card>

      <RunsState sel={sel} what="Run details" />
      {sel.selected && (
        <div className={s.wide}>
          <RunDetail id={sel.selected.run_id} />
          <History runs={sel.runs.data ?? []} selected={sel.selected.run_id} onSelect={sel.select} />
        </div>
      )}
    </div>
  );
}

function RunDetail({ id }: { id: string }) {
  const q = useRedRun(id);
  if (q.isPending) return <Card title={`Run ${id}`}><Loading /></Card>;
  if (q.isError) return <Card title={`Run ${id}`}><ErrorState error={q.error} /></Card>;
  const r = q.data;
  const end = campaignEnd(r);
  const plan = planInfo(r)[0];
  const planner = r.no_llm
    ? "Deterministic order (LLM off)"
    : !plan
      ? "A-03 LLM requested"
      : plan.source === "llm"
        ? "A-03 LLM order used (advisory)"
        : `A-03 asked, not used: ${PLAN_RESULT_TEXT[plan.result] ?? plan.result}`;
  return (
    <Card title={<>Run <span className="mono">{r.run_id}</span></>} actions={<RunStatusPill status={r.status} />}>
      <Stepper steps={phaseSteps(r)} />
      <Section title="Run">
        <KeyValue
          rows={[
            ["Started", dayTime(r.started_at)],
            ["Finished", dayTime(r.finished_at)],
            ["Duration", fmtDuration(runDuration(r))],
            ["Planner", planner],
            ["Mode / exercise", <span className="mono">{r.campaign_run?.mode ?? "—"} · {r.campaign_run?.exercise_run_id ?? "—"}</span>],
            ["Outcome", end ? `${end.verified} verified · ${end.weaknesses} weaknesses · ${end.posted} posted · ${end.queued} queued · ${end.rejected} rejected` : "—"],
          ]}
        />
        {r.error && <p className={s.note} style={{ color: "var(--bad)", marginTop: 10 }}>{r.error}</p>}
      </Section>
      <Section title={`Operator audit (${r.audit.length})`}>
        {r.audit.length === 0 ? (
          <p className={s.note}>No audit lines yet.</p>
        ) : (
          <Timeline
            items={r.audit.map((a, i) => ({
              key: `${a.ts}-${i}`,
              color: a.result && a.result !== "ok" ? "var(--warn)" : ACTION_COLOR[a.action] ?? "var(--slate)",
              title: (
                <>
                  <b className="mono">{a.action}</b>
                  {a.target && <span className="mono dim">{a.target}</span>}
                  {a.result && <Pill tone={a.result === "ok" ? "ok" : "warn"}>{a.result}</Pill>}
                </>
              ),
              when: dayTime(a.ts),
              detail:
                a.action === "engine.run" || a.action === "campaign.end"
                  ? `verified ${a.verified ?? 0} · rejected ${a.rejected ?? 0} · weaknesses ${a.weaknesses ?? 0}`
                  : a.action === "plan"
                    ? `source ${a.source ?? "—"} · ${a.n ?? "?"} hypotheses`
                    : undefined,
            }))}
          />
        )}
      </Section>
      <Section title="Log tail">
        <pre className={s.log}>{r.log_tail.length ? r.log_tail.join("\n") : "(no output yet)"}</pre>
      </Section>
    </Card>
  );
}

type HistoryRow = RunSummary & { end: ReturnType<typeof campaignEnd> };

function History({ runs, selected, onSelect }: { runs: RunSummary[]; selected: string; onSelect: (id: string) => void }) {
  const finished = useMemo(() => runs.filter((r) => r.status === "done").map((r) => r.run_id), [runs]);
  const recs = useRedRunRecords(finished);
  // Outcomes are joined into the rows: TanStack Table caches cell values per row until `data` changes.
  const rows = useMemo<HistoryRow[]>(() => {
    const byId = new Map(recs.data.map((r) => [r.run_id, campaignEnd(r)]));
    return runs.map((r) => ({ ...r, end: byId.get(r.run_id) ?? null }));
  }, [runs, recs.data]);
  const columns = useMemo<ColumnDef<HistoryRow, any>[]>(
    () => [
      { header: "Run", accessorKey: "run_id", cell: (c) => <span className="mono" style={{ fontWeight: c.row.original.run_id === selected ? 800 : 500 }}>{c.getValue()}</span> },
      { header: "Status", accessorKey: "status", cell: (c) => <RunStatusPill status={c.getValue()} /> },
      { header: "Started", accessorKey: "started_at", cell: (c) => <span className="mono dim">{dayTime(c.getValue())}</span> },
      { header: "LLM", accessorKey: "no_llm", cell: (c) => (c.getValue() ? <span className="dim">off</span> : <Pill tone="purple">A-03</Pill>) },
      { id: "verified", header: "Verified", meta: { numeric: true }, accessorFn: (r) => r.end?.verified ?? null, cell: (c) => c.getValue() ?? "—" },
      { id: "weak", header: "Weak.", meta: { numeric: true }, accessorFn: (r) => r.end?.weaknesses ?? null, cell: (c) => c.getValue() ?? "—" },
    ],
    [selected],
  );
  return (
    <Card title="History" subtitle={`${runs.length} runs`} flush>
      <DataTable data={rows} columns={columns} onRowClick={(r) => onSelect(r.run_id)} />
    </Card>
  );
}
