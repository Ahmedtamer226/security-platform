import { Bot, Globe, Smartphone, Workflow } from "lucide-react";
import type { ReactNode } from "react";
import { Card, Chart, Loading, PageHeader, Pill } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { DOMAINS, domainRollup, engineResults } from "../derive";
import { RedGate } from "../shared";
import { HISTORY_WINDOW, useRedHistory } from "../useRedHistory";
import s from "../red.module.css";

const ICON: Record<string, ReactNode> = { web_session: <Globe />, business_logic: <Workflow />, llm: <Bot />, api_mobile: <Smartphone /> };

export default function DomainsPage() {
  return (
    <>
      <PageHeader title="Attack Domains" subtitle={`What each attack engine did across the last ${HISTORY_WINDOW} completed campaigns.`} srs={["M02-02", "M02-03", "M02-04", "M02-05"]} />
      <RedGate>
        <Domains />
      </RedGate>
    </>
  );
}

function Domains() {
  const h = useRedHistory();
  if (h.runs.isPending || h.records.pending) return <Loading />;
  const roll = domainRollup(h.records.data);
  const perRun = [...h.records.data].reverse().map((r) => ({ id: r.run_id, res: engineResults(r) }));

  return (
    <div className={s.stack}>
      <div className={s.grid4}>
        {DOMAINS.map((d) => {
          const t = roll[d.engine]!;
          return (
            <div key={d.engine} className={s.domain}>
              <div className={s.domainHead}>
                <span style={{ color: "var(--red)" }}>{ICON[d.engine]}</span>
                <h3>{d.label}</h3>
                <span style={{ flex: 1 }} />
                <Pill>{d.srs}</Pill>
              </div>
              <p className={s.note}>{d.blurb}</p>
              <div className={s.domainNums}>
                <div><b>{t.verified}</b><span>verified</span></div>
                <div><b>{t.rejected}</b><span>discarded</span></div>
                <div title="weaknesses"><b>{t.weaknesses}</b><span>weak.</span></div>
              </div>
              <div className="dim" style={{ fontSize: 12 }}>
                {t.runs === 0 ? "Not executed in any recorded run: the planner had no hypothesis for this engine on the lab targets." : `Ran in ${t.runs} campaign(s) · last ${dayTime(t.lastTs)}`}
              </div>
            </div>
          );
        })}
      </div>
      <Card title="Outcomes per run and engine" subtitle="engine.run audit lines">
        {perRun.length === 0 ? (
          <p className={s.note}>No completed run yet.</p>
        ) : (
          <Chart
            height={280}
            ariaLabel="Verified, discarded and weakness counts per engine per run"
            option={{
              tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
              legend: { top: 0 },
              grid: { left: 36, right: 12, top: 34, bottom: 46 },
              xAxis: {
                type: "category",
                data: perRun.flatMap((r) => r.res.map((e) => `${r.id.slice(0, 6)}\n${e.engine}`)),
                axisLabel: { fontSize: 10, interval: 0 },
              },
              yAxis: { type: "value", minInterval: 1 },
              series: (["verified", "rejected", "weaknesses"] as const).map((k, i) => ({
                name: k === "rejected" ? "discarded" : k,
                type: "bar",
                stack: "o",
                barMaxWidth: 26,
                itemStyle: { color: ["#22c55e", "#64748b", "#f59e0b"][i] },
                data: perRun.flatMap((r) => r.res.map((e) => e[k])),
              })),
            }}
          />
        )}
      </Card>
    </div>
  );
}
