import { useState } from "react";
import { Download } from "lucide-react";
import type { Assertion } from "../../api/contracts/finding";
import { Button, CodeBlock, Drawer, KeyValue, Pill, Section, SeverityPill, Tabs, Tag, downloadJson } from "../../design-system";
import { cvssBand, dayTime } from "../../shared/derive";
import type { FindingRow } from "./derive";
import { sarifBundle } from "./derive";
import s from "./red.module.css";

type Tab = "overview" | "poc" | "chain" | "sarif";

const fmtAssertion = (a: Assertion) => `${a.step_id}: ${a.subject}${a.json_path ? `(${a.json_path})` : ""} ${a.op} ${JSON.stringify(a.value)}`;

/** Everything a Finding v1.0 carries: evidence, the replayable PoC, the chain and its SARIF. */
export function FindingDrawer({ f, onClose }: { f: FindingRow; onClose: () => void }) {
  const [tab, setTab] = useState<Tab>("overview");
  const band = cvssBand(f.cvss_score);
  const poc = f.poc;
  return (
    <Drawer
      title={f.title}
      onClose={onClose}
      subtitle={
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {band !== "none" && <SeverityPill severity={band} />}
          <Pill tone="ok">verified</Pill>
          <Pill tone={f.export_state === "queued" ? "info" : "bad"}>{f.export_state === "queued" ? "queued for GRC" : "rejected by GRC"}</Pill>
          <Tag mono>{f.cwe}</Tag>
          <Tag mono>{f.mitre_attack_id}</Tag>
        </div>
      }
      actions={
        <>
          <Button icon={<Download />} onClick={() => downloadJson(`finding-${f.finding_id}.json`, stripRow(f))}>JSON</Button>
          <Button icon={<Download />} onClick={() => downloadJson(`finding-${f.finding_id}.sarif`, sarifBundle([f]))}>SARIF</Button>
        </>
      }
    >
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "poc", label: "PoC replay", count: poc.steps.length },
          { id: "chain", label: "Attack chain", count: f.chain_steps.length },
          { id: "sarif", label: "SARIF" },
        ]}
      />
      {tab === "overview" && (
        <>
          <KeyValue
            rows={[
              ["CVSS v3.1", <><b>{f.cvss_score.toFixed(1)}</b> <span className="mono dim">{f.cvss_vector}</span></>],
              ["Category", poc.vulnerability.category],
              ["STRIDE", f.stride.map((x) => <Tag key={x}>{x}</Tag>)],
              ["Asset", <span className="mono">{f.asset_id}</span>],
              ["Exercise", <span className="mono">{f.exercise_run_id}</span>],
              ["Run", <span className="mono">{f.run_id}</span>],
              ["Detected", dayTime(f.detected_at)],
              ["Finding ID", <span className="mono">{f.finding_id}</span>],
            ]}
          />
          <Section title="Evidence">
            <KeyValue rows={[["Type", <Pill tone="info">{f.evidence.type}</Pill>], ["Detail", f.evidence.detail], ["Artifact", <span className="mono">{f.evidence.artifact_ref ?? "—"}</span>]]} />
          </Section>
          <Section title="Verification">
            <KeyValue
              rows={[
                ["Replay", <><Pill tone={poc.replay.result === "vulnerable" ? "bad" : "ok"}>{poc.replay.result}</Pill> <span className="dim">{poc.replay.status} by {poc.replay.verifier} · {dayTime(poc.replay.verified_at)}</span></>],
                ["Control check", <Pill tone={poc.control_check.result === "passed" ? "ok" : "bad"}>{poc.control_check.result}</Pill>],
                ["Auth", `${poc.auth.session_type}${poc.auth.required ? ` · login step ${poc.auth.login_step ?? "?"}` : " · not required"}`],
              ]}
            />
          </Section>
        </>
      )}
      {tab === "poc" && (
        <>
          {poc.steps.map((st) => (
            <Section key={st.step_id} title={`Step ${st.step_id}${st.depends_on.length ? ` · after ${st.depends_on.join(", ")}` : ""}`}>
              <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 6, flexWrap: "wrap" }}>
                <Pill tone="info">{st.method}</Pill>
                <span className="mono" style={{ wordBreak: "break-all" }}>{st.url}</span>
                <span style={{ flex: 1 }} />
                <span className="dim">expects {st.expected.status}{st.expected.body_contains ? ` + "${st.expected.body_contains}"` : ""}</span>
              </div>
              {st.body != null && <CodeBlock>{typeof st.body === "string" ? st.body : JSON.stringify(st.body, null, 2)}</CodeBlock>}
            </Section>
          ))}
          <Section title="Success assertions (all must hold)">
            <CodeBlock>{poc.assertions.success.map(fmtAssertion).join("\n") || "(none)"}</CodeBlock>
          </Section>
          <Section title="Failure assertions (patched when these hold)">
            <CodeBlock>{poc.assertions.failure.map(fmtAssertion).join("\n") || "(none)"}</CodeBlock>
          </Section>
          <Section title="Raw PoC Replay v1.0" actions={<Button variant="ghost" onClick={() => downloadJson(`poc-${poc.poc_id}.json`, poc)}>Download</Button>}>
            <CodeBlock>{JSON.stringify(poc, null, 2)}</CodeBlock>
          </Section>
        </>
      )}
      {tab === "chain" && (
        f.chain_steps.length === 0 ? <p className={s.note}>Single-step finding: no chain.</p> : (
          <div>
            {[...f.chain_steps].sort((a, b) => a.order - b.order).map((c) => (
              <div key={c.order} className={s.chainStep}>
                <span className={s.chainNum}>{c.order}</span>
                <div>
                  <div>{c.description}</div>
                  <div style={{ marginTop: 4 }}><Tag mono>{c.poc_step_id}</Tag>{c.mitre_attack_id && <Tag mono>{c.mitre_attack_id}</Tag>}</div>
                </div>
              </div>
            ))}
          </div>
        )
      )}
      {tab === "sarif" && <CodeBlock>{JSON.stringify(f.sarif, null, 2)}</CodeBlock>}
    </Drawer>
  );
}

/** The exported JSON is the contract payload itself, without the UI's bookkeeping fields. */
export function stripRow(f: FindingRow) {
  const { run_id: _r, export_state: _e, ...finding } = f;
  return finding;
}
