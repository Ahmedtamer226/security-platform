import { ArrowRight, BadgeCheck, BrainCircuit } from "lucide-react";
import { useRedRun } from "../../../api/hooks";
import { Card, ErrorState, Loading, PageHeader, Pill, Toolbar } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { PLAN_RESULT_TEXT, campaignEnd, engineResults, planInfo } from "../derive";
import { RedGate, RunPicker, RunsState, useSelectedRun } from "../shared";
import s from "../red.module.css";

export default function VerificationPage() {
  return (
    <>
      <PageHeader title="Verification Gate" subtitle="Only hypotheses whose PoC replay proves the vulnerability become findings; everything else is discarded or kept as a weakness." srs={["M04-03", "M04-02"]} />
      <RedGate>
        <Verification />
      </RedGate>
    </>
  );
}

function Verification() {
  const sel = useSelectedRun();
  const q = useRedRun(sel.selected?.run_id);
  if (!sel.selected) return <RunsState sel={sel} what="The verification outcome" />;
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  const engines = engineResults(q.data);
  const plans = planInfo(q.data);
  const end = campaignEnd(q.data);
  const tested = engines.reduce((n, e) => n + e.verified + e.rejected + e.weaknesses, 0);
  const verified = engines.reduce((n, e) => n + e.verified, 0);
  const rejected = engines.reduce((n, e) => n + e.rejected, 0);
  const weak = engines.reduce((n, e) => n + e.weaknesses, 0);

  return (
    <div className={s.stack}>
      <Toolbar><RunPicker sel={sel} /></Toolbar>
      <Card title="Gate outcome" icon={<BadgeCheck />} subtitle={`run ${q.data.run_id}`}>
        <div className={s.gate}>
          <div className={s.gateBox}><b>{tested}</b><span>hypotheses with a result</span></div>
          <ArrowRight className={s.gateArrow} />
          <div className={s.gateBox} style={{ borderColor: "color-mix(in srgb, var(--ok) 50%, transparent)" }}>
            <b style={{ color: "var(--ok)" }}>{verified}</b><span>verified (PoC replay passed)</span>
          </div>
          <ArrowRight className={s.gateArrow} />
          <div className={s.gateBox}>
            <b>{end ? end.posted + end.queued : "—"}</b><span>exported ({end?.posted ?? 0} posted · {end?.queued ?? 0} queued)</span>
          </div>
        </div>
        <div className={s.grid2} style={{ marginTop: 14 }}>
          <div className={s.gateBox}><b className="dim">{rejected}</b><span>discarded: replay did not prove it</span></div>
          <div className={s.gateBox}><b style={{ color: "var(--warn)" }}>{weak}</b><span>weaknesses: observed, not exploitable as a finding</span></div>
        </div>
        <p className={s.note} style={{ marginTop: 12 }}>
          Per-hypothesis verdicts are not exposed by the Red API yet; these counts come from the run's <code>engine.run</code> audit lines.
        </p>
      </Card>
      <div className={s.grid2}>
        <Card title="Per engine">
          {engines.length === 0 ? <p className={s.note}>No engine ran in this run.</p> : engines.map((e) => (
            <div key={e.ts + e.engine} style={{ display: "flex", gap: 8, alignItems: "center", padding: "6px 0", borderBottom: "1px dashed var(--line-soft)" }}>
              <b className="mono">{e.engine}</b>
              <span style={{ flex: 1 }} />
              <Pill tone="ok">{e.verified} verified</Pill>
              <Pill>{e.rejected} discarded</Pill>
              <Pill tone="warn">{e.weaknesses} weak.</Pill>
            </div>
          ))}
        </Card>
        <Card title="AI planner (A-03)" icon={<BrainCircuit />} subtitle="advisory only">
          {plans.length === 0 ? <p className={s.note}>No planner step recorded.</p> : plans.map((p, i) => (
            <div key={i} style={{ padding: "4px 0" }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <Pill tone={p.source === "llm" ? "purple" : "slate"}>{p.source === "llm" ? "LLM order used" : "deterministic order"}</Pill>
                <span className="mono dim">{p.result}</span>
                <span className="dim">{p.hypotheses ?? "?"} hypotheses</span>
                <span style={{ flex: 1 }} />
                <span className="mono faint">{dayTime(p.ts)}</span>
              </div>
              <p className={s.note} style={{ marginTop: 6 }}>{PLAN_RESULT_TEXT[p.result] ?? p.result}</p>
            </div>
          ))}
          <p className={s.note} style={{ marginTop: 8 }}>The planner only orders hypotheses. It cannot add, remove or verify one: verification is always the PoC replay above.</p>
        </Card>
      </div>
    </div>
  );
}
