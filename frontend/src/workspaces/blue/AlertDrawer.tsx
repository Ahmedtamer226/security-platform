import { useState } from "react";
import type { Alert } from "../../api/blue";
import { Chart, CodeBlock, Drawer, KeyValue, Pill, Section, SeverityPill, Tabs, Tag } from "../../design-system";
import { dayTime } from "../../shared/derive";
import { technique } from "../../shared/mitre";
import { prettyRaw } from "./derive";
import { KindPill, TierPill, pct } from "./shared";
import s from "./blue.module.css";

type Tab = "why" | "evidence" | "brief";

/** M06-02/03: why the alert fired (rule reasons + SHAP), its raw evidence and the triage brief. */
export function AlertDrawer({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const [tab, setTab] = useState<Tab>("why");
  const xai = alert.xai;
  const feats = [...(xai?.top_features ?? [])].sort((a, b) => Math.abs(a.shap) - Math.abs(b.shap));
  return (
    <Drawer
      title={alert.name}
      onClose={onClose}
      subtitle={
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <SeverityPill severity={alert.severity} />
          <KindPill alert={alert} />
          {alert.low_confidence && <Pill tone="warn">low confidence</Pill>}
          {alert.ml?.novel && <Pill tone="purple">novel behaviour</Pill>}
          {alert.mitre_ids.map((m) => <Tag key={m} mono title={technique(m)?.name}>{m}</Tag>)}
        </div>
      }
    >
      <KeyValue
        rows={[
          ["Entity", <span className="mono">{alert.entity ?? "—"}</span>],
          ["Asset", <>{alert.asset?.hostname ?? alert.host_id ?? "—"} <TierPill tier={alert.asset?.criticality_tier} /></>],
          ["Confidence / priority", `${pct(alert.confidence, 0)} · ${pct(alert.priority, 0)}`],
          ["Activity", `${dayTime(alert.first_seen)} → ${dayTime(alert.last_seen)}`],
          ["Triggered / detected", `${dayTime(alert.trigger_at)} · ${dayTime(alert.detected_at)}`],
          ["Detected by", alert.detection_sources.map((d) => <Tag key={d} mono>{d}</Tag>)],
          ["Exercise", alert.correlation?.correlated ? <span className="mono">{alert.correlation.exercise_run_ids.join(", ")}</span> : <span className="dim">not correlated with a Red exercise</span>],
        ]}
      />
      <div style={{ marginTop: 16 }}>
        <Tabs
          value={tab}
          onChange={setTab}
          tabs={[
            { id: "why", label: "Why it fired" },
            { id: "evidence", label: "Evidence", count: alert.evidence_count ?? alert.evidence.length },
            { id: "brief", label: "Triage brief" },
          ]}
        />
      </div>
      {tab === "why" && (
        <>
          {xai?.rule_reasons && xai.rule_reasons.length > 0 && (
            <Section title={`Rule ${xai.rule_id ?? ""}`}>
              <ul className={s.reasons}>{xai.rule_reasons.map((r) => <li key={r}>{r}</li>)}</ul>
            </Section>
          )}
          <Section title={`SHAP · ${xai?.model ?? "model"}${xai?.shap_engine ? ` · ${xai.shap_engine}` : ""}`}>
            {feats.length === 0 ? (
              <p className={s.note}>No feature attributions for this alert.</p>
            ) : (
              <>
                <p className={s.note} style={{ marginBottom: 6 }}>
                  ML score <b>{xai?.score?.toFixed(3) ?? "—"}</b> from a base value of {xai?.base_value?.toFixed(3) ?? "—"}. Red bars pushed the score up, blue bars pulled it down.
                </p>
                <Chart
                  height={Math.max(160, feats.length * 34)}
                  ariaLabel="SHAP contribution per feature"
                  option={{
                    grid: { left: 8, right: 54, top: 6, bottom: 6 },
                    tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, valueFormatter: (v: unknown) => (typeof v === "number" ? v.toFixed(4) : String(v)) },
                    xAxis: { type: "value", splitLine: { lineStyle: { opacity: 0.25 } } },
                    yAxis: { type: "category", data: feats.map((f) => `${f.feature} = ${f.value}`), axisLabel: { fontSize: 11 } },
                    series: [{
                      type: "bar",
                      barMaxWidth: 18,
                      data: feats.map((f) => ({ value: f.shap, itemStyle: { color: f.shap >= 0 ? "#ef4444" : "#3b82f6", borderRadius: 3 } })),
                      label: { show: true, position: "right", formatter: (p: { value: number }) => (p.value >= 0 ? "+" : "") + p.value.toFixed(3), fontSize: 11, color: "#aab4c8" },
                    }],
                  }}
                />
              </>
            )}
          </Section>
          {alert.ml && (
            <Section title="Anomaly model">
              <KeyValue rows={[["Score", alert.ml.score?.toFixed(4) ?? "—"], ["Novelty", alert.ml.novelty?.toFixed(4) ?? "—"], ["Novel", alert.ml.novel ? "yes" : "no"]]} />
            </Section>
          )}
          {xai?.summary && (
            <Section title="Plain-language explanation">
              <p className={s.brief}>{xai.summary}</p>
            </Section>
          )}
        </>
      )}
      {tab === "evidence" && (
        <>
          {(alert.evidence_count ?? 0) > alert.evidence.length && (
            <p className={s.note}>Showing the {alert.evidence.length} evidence events Blue attaches, of {alert.evidence_count} that matched.</p>
          )}
          {alert.evidence.map((e) => (
            <Section key={e.event_id} title={`${e.source} · ${dayTime(e.timestamp_utc)} · ${e.event_id}`}>
              <CodeBlock>{prettyRaw(e.raw_log)}</CodeBlock>
            </Section>
          ))}
        </>
      )}
      {tab === "brief" && (
        <Section title={`Generated by ${alert.triage_engine ?? "—"}`}>
          {alert.triage_brief ? <p className={s.brief}>{alert.triage_brief}</p> : <p className={s.note}>No triage brief for this alert.</p>}
          <p className={s.note} style={{ marginTop: 10 }}>
            {alert.triage_engine === "template"
              ? "Built from Blue's MITRE knowledge base with a fixed template (the local LLM was not used for this alert)."
              : "Retrieved MITRE context summarised by the local model; the detection itself never depends on it."}
          </p>
        </Section>
      )}
    </Drawer>
  );
}
