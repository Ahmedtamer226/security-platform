import { Cpu, Gauge, Route } from "lucide-react";
import { Card, Loading, PageHeader, Pill, Stat, Stats } from "../../../design-system";
import { PLAN_RESULT_TEXT } from "../../red/derive";
import { plannerOutcomes } from "../derive";
import { useModelData } from "../useAdminData";
import s from "../admin.module.css";

export default function LlmPage() {
  const d = useModelData();
  const plan = plannerOutcomes(d.red.records);
  const o = d.ollama;
  return (
    <>
      <PageHeader title="LLM Routing & Usage" subtitle="Which tasks use the local LLM, how often it answered usefully, and where usage is metered." srs={["E05-01", "E06-01"]} />
      <div className={s.stack}>
        <div className={s.grid3}>
          <Card title="Local Ollama" icon={<Cpu />}>
            {d.services.isPending ? <Loading compact /> : o ? (
              <>
                <Pill tone={o.up ? "ok" : "bad"} dot>{o.up ? "up" : "down"}</Pill> <span className="mono dim" style={{ fontSize: 12 }}>{o.endpoint}</span>
                <div style={{ fontSize: 12.5, marginTop: 8 }}>Models: <span className="mono">{o.models?.join(", ") || "—"}</span></div>
                <div style={{ fontSize: 12.5 }}>Probe latency: <b>{o.latency_ms ?? "—"} ms</b></div>
              </>
            ) : <p className={s.note}>Red did not report an LLM dependency.</p>}
            <p className={s.note} style={{ marginTop: 8 }}>Local only: no external LLM provider is used.</p>
          </Card>
          <Card title="Routing" icon={<Route />}>
            <ul className="dim" style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, lineHeight: 1.65 }}>
              <li><b style={{ color: "var(--ink)" }}>Red planner</b> → Ollama <span className="mono">qwen2.5:3b</span>, temperature 0, 120 s ceiling → else deterministic order</li>
              <li><b style={{ color: "var(--ink)" }}>Blue triage</b> → Ollama when configured, 120 s → else template brief</li>
            </ul>
            <p className={s.note} style={{ marginTop: 8 }}>Both fall back without the LLM, so a model outage never stops a run or an alert (E06-01 provider fallback).</p>
          </Card>
          <Card title="Blue triage engines" icon={<Gauge />} subtitle="current alerts">
            {d.triageEngines.length === 0 ? <p className={s.note}>No alert yet.</p> : d.triageEngines.map(([e, n]) => <div key={e} style={{ fontSize: 13 }}><span className="mono">{e}</span>: <b>{n}</b></div>)}
            <p className={s.note} style={{ marginTop: 8 }}>"template" means Blue used its deterministic brief.</p>
          </Card>
        </div>
        <Card title="Red planner outcomes" subtitle={`last ${d.red.records.length} finished runs`}>
          {d.red.pending ? <Loading compact /> : plan.total === 0 ? <p className={s.note}>No plan step recorded yet.</p> : (
            <>
              <Stats>
                <Stat label="Plan steps" value={plan.total} />
                <Stat label="LLM order used" value={plan.llm} />
                <Stat label="Deterministic fallback" value={plan.fallback} />
              </Stats>
              <div style={{ marginTop: 12 }}>
                {plan.byResult.map(([r, n]) => (
                  <div key={r} style={{ display: "flex", gap: 10, alignItems: "center", padding: "5px 0", fontSize: 13 }}>
                    <Pill tone={r === "ok" ? "ok" : "slate"}>{r}</Pill><b>{n}</b><span className="dim">{PLAN_RESULT_TEXT[r] ?? ""}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </Card>
        <Card title="Token usage & cost (E05-01)">
          <p className={s.note}>
            Red and Blue each append one line per LLM call to a local usage log (Red: <span className="mono">llm-usage/red.jsonl</span> in its output folder; Blue records
            prompt and completion tokens and latency). Neither service exposes that log over its API, so per-run tokens, cost and budgets are not shown here.
            Displaying them needs a read-only usage route on each service.
          </p>
        </Card>
      </div>
    </>
  );
}
