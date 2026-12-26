import { BrainCircuit, ShieldCheck } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { AwaitingBackend, Card, DataTable, PageHeader, Pill } from "../../../design-system";
import { PORTS } from "../../../api/ports/registry";
import type { AiModelRow } from "../../../api/grc-read";
import { LiveBody, LiveTag, useGrcRead } from "../../grc/live";
import { plannerOutcomes } from "../derive";
import { useModelData } from "../useAdminData";
import { Workflows } from "../../grc/actions";
import { AI_MODEL_FLOWS } from "../../grc/flows";
import s from "../admin.module.css";

const live = (v: React.ReactNode, ok = true) => <Pill tone={ok ? "ok" : "slate"} dot>{v}</Pill>;

const AIMODEL_COLS: ColumnDef<AiModelRow, any>[] = [
  { header: "Model", id: "model", accessorFn: (m) => m.name ?? m.model_id },
  { header: "Team", id: "team", accessorFn: (m) => m.team ?? "—" },
  { header: "Provider", id: "provider", accessorFn: (m) => m.provider ?? "—" },
  { header: "Status", accessorKey: "approval_status" },
  { header: "Reviewed by", id: "reviewed_by", accessorFn: (m) => m.reviewed_by ?? "—" },
];

export default function AiGovernancePage() {
  const d = useModelData();
  const models = useGrcRead<AiModelRow[]>("grc.ai-governance", "list", (a) => a.aiModels());
  const plan = plannerOutcomes(d.red.records);
  const m = d.metrics.data;
  return (
    <>
      <PageHeader title="AI Model Governance" subtitle="Every Red and Blue AI model, what it may decide, what data it sees, and how it fails safe. ISO/IEC 42001 and PDPL/GDPR assessment comes from GRC." srs={["M08-04"]} />
      <div className={s.stack}>
        <div className={s.grid2}>
          <div className={s.model}>
            <h4><BrainCircuit size={16} style={{ color: "var(--red)" }} />Red attack planner <Pill tone="critical">Red · A-03</Pill></h4>
            <div style={{ fontSize: 12.5 }}>
              Model <span className="mono">{d.ollama?.models?.join(", ") ?? "qwen2.5:3b"}</span> on local Ollama {d.ollama ? live(d.ollama.up ? `up · ${d.ollama.latency_ms ?? "?"} ms` : "down", d.ollama.up) : <Pill tone="slate">status unknown</Pill>}
            </div>
            <div style={{ fontSize: 12.5 }}>
              Last {d.red.records.length} runs: {plan.total === 0 ? "no plan step recorded" : <><b>{plan.llm}</b> LLM orders accepted · <b>{plan.fallback}</b> deterministic fallbacks</>}
            </div>
            <ul className={s.controls}>
              <li><b>Autonomy limit:</b> advisory only. It reorders hypotheses Red already generated and never decides that a vulnerability exists; the deterministic verification gate does.</li>
              <li><b>Output check:</b> any answer that is not an exact permutation of the input is rejected and the deterministic order is used.</li>
              <li><b>Data minimisation:</b> the prompt carries only opaque item IDs, a family name, a technique label and a CVSS number: no host, no credentials.</li>
              <li><b>Fail-safe:</b> timeout (120 s), unreachable server or invalid JSON all fall back; Red works with no LLM at all.</li>
              <li><b>Logging:</b> one usage line per call (model, latency, outcome), never a payload or secret.</li>
            </ul>
          </div>
          <div className={s.model}>
            <h4><BrainCircuit size={16} style={{ color: "var(--blue)" }} />Blue detection models <Pill tone="info">Blue · M06</Pill></h4>
            <div style={{ fontSize: 12.5 }}>
              Classifier <span className="mono">{m?.model ?? "—"}</span> (random forest){m ? <> · threshold <b>{m.threshold ?? "—"}</b> · evaluated on <b>{m.test_windows ?? "—"}</b> test windows</> : " · no evaluation report"}
            </div>
            <div style={{ fontSize: 12.5 }}>
              Novelty model: isolation forest · <b>{d.novel}</b> novel and <b>{d.lowConf}</b> low-confidence of {d.alerts.data?.length ?? "—"} alerts · explainer <span className="mono">{d.shapEngines.join(", ") || "—"}</span>
            </div>
            <ul className={s.controls}>
              <li><b>Autonomy limit:</b> low-confidence or novel verdicts are escalated, never auto-contained. Auto-containment only for tier 3–4 assets at confidence ≥ 0.8; tier 1–2 always need an analyst.</li>
              <li><b>Explainability:</b> every ML alert carries SHAP feature contributions (see Alert Triage).</li>
              <li><b>Self-protection:</b> protected IPs, hosts and accounts are never contained; firewall and AD drivers run as dry runs.</li>
            </ul>
          </div>
          <div className={s.model}>
            <h4><BrainCircuit size={16} style={{ color: "var(--blue)" }} />Blue triage assistant (RAG) <Pill tone="info">Blue · M06-04</Pill></h4>
            <div style={{ fontSize: 12.5 }}>
              Engines in current alerts: {d.triageEngines.length ? d.triageEngines.map(([e, n]) => <Pill key={e} tone="slate"><span className="mono">{e}</span> × {n}</Pill>) : "—"}
            </div>
            <ul className={s.controls}>
              <li><b>Autonomy limit:</b> explains only. Its brief is stored as text and never decides whether an alert is real or triggers containment.</li>
              <li><b>Prompt-injection control:</b> log lines are attacker-controlled, so they are passed quoted, truncated and stripped of control characters, marked as data. A successful injection could only change a brief's wording.</li>
              <li><b>Data:</b> sees the alert, retrieved MITRE notes, the asset's GRC context (tier, MTD, standards) and a few evidence lines; runs on local Ollama only.</li>
              <li><b>Fail-safe:</b> missing, slow or invalid model answers fall back to a deterministic template brief.</li>
            </ul>
          </div>
          <Card title="ISO/IEC 42001 & PDPL/GDPR registry" icon={<ShieldCheck />} subtitle="per-model assessment" actions={models.enabled ? <LiveTag /> : undefined}>
            {models.enabled ? (
              <LiveBody query={models} empty="No AI models registered in GRC yet.">
                {(rows) => <DataTable data={rows} columns={AIMODEL_COLS} />}
              </LiveBody>
            ) : (
              <AwaitingBackend compact port="grc.ai-governance" srs={PORTS["grc.ai-governance"].srs}>
                GRC records each model's compliance status against ISO/IEC 42001 and PDPL/GDPR, with its owner and review date. Sign in to the GRC Hub to load the registry. The controls on the left are read from Red's and Blue's own code and live state.
              </AwaitingBackend>
            )}
          </Card>
        </div>
        <Workflows title="ISO/IEC 42001 and PDPL/GDPR assessment" flows={AI_MODEL_FLOWS} />
        <p className={s.note}>Each card's model name, status and counts are live. The controls listed are the safeguards documented in Red's <span className="mono">orchestrator/planner.py</span> and Blue's <span className="mono">triage/rag.py</span>, <span className="mono">detection/ml.py</span> and <span className="mono">blue.yaml</span>.</p>
      </div>
    </>
  );
}
