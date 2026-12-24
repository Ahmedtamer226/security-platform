import { Lock, Server, ShieldCheck } from "lucide-react";
import { useRedScope, useRedServices } from "../../../api/hooks";
import { Card, ErrorState, KeyValue, Loading, PageHeader, Pill, Tag } from "../../../design-system";
import { RedGate } from "../shared";
import s from "../red.module.css";

const KIND_LABEL: Record<string, string> = { llm: "AI planner (A-03)", lab: "Lab sandbox" };
const ROLE: Record<string, string> = {
  ollama: "Orders hypotheses only; never decides that a vulnerability exists",
  "lab-vulnapp": "The deliberately vulnerable target the live campaign attacks",
  "lab-oob-listener": "Receives out-of-band callbacks that prove blind vulnerabilities",
};

export default function ScopePage() {
  return (
    <>
      <PageHeader title="Scope & Sandbox" subtitle="Where Red is allowed to send traffic, and the health of the verifier, lab and OOB services it depends on." srs={["M04-01", "M04-02"]} />
      <RedGate>
        <Scope />
      </RedGate>
    </>
  );
}

function Scope() {
  const scope = useRedScope();
  const services = useRedServices();
  return (
    <div className={s.grid2}>
      <Card title="Transport allowlist" icon={<Lock />} subtitle="GET /api/v1/red/scope">
        {scope.isPending ? <Loading /> : scope.isError ? <ErrorState error={scope.error} /> : scope.data.valid ? (
          <>
            <KeyValue
              rows={[
                ["Scope file", <span className="mono">{scope.data.file}</span>],
                ["Hosts", scope.data.allowed_hosts.map((h) => <Tag key={h} mono>{h}</Tag>)],
                ["Networks", scope.data.allowed_networks.map((h) => <Tag key={h} mono>{h}</Tag>)],
                ["Schemes", scope.data.allowed_schemes.map((h) => <Tag key={h} mono>{h}</Tag>)],
                ["Strict hosts", scope.data.strict_hosts ? <><Pill tone="ok">on</Pill> <span className="dim">a DNS name must be listed, and every IP it resolves to must be in an allowed network</span></> : <><Pill tone="warn">off</Pill> <span className="dim">unlisted hosts are admitted if they resolve inside an allowed network</span></>],
              ]}
            />
            <p className={s.note} style={{ marginTop: 14 }}>
              Every request Red makes (recon, attack engines, verifier replay) goes through this guard; anything outside it is refused before
              a socket opens. The file is read-only here: changing scope is a reviewed edit to <code>scope.yaml</code>, not a UI action.
            </p>
          </>
        ) : (
          <ErrorState error={new Error(`scope.yaml is invalid: ${scope.data.error}. Red refuses to run until it is fixed.`)} />
        )}
      </Card>
      <Card title="Sandbox & verifier services" icon={<Server />} subtitle="GET /api/v1/red/services">
        {services.isPending ? <Loading /> : services.isError ? <ErrorState error={services.error} /> : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {services.data.map((x) => (
              <div key={x.name} style={{ border: "1px solid var(--line-soft)", borderRadius: 12, padding: 12 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <b>{x.name}</b>
                  <span className="dim" style={{ fontSize: 12 }}>{KIND_LABEL[x.kind] ?? x.kind}</span>
                  <span style={{ flex: 1 }} />
                  <Pill tone={x.up ? "ok" : "bad"} dot>{x.up ? `up · ${x.latency_ms ?? "?"} ms` : "down"}</Pill>
                </div>
                <div className="mono dim" style={{ fontSize: 12, marginTop: 4 }}>{x.endpoint}</div>
                {x.models && x.models.length > 0 && <div style={{ marginTop: 6 }}>{x.models.map((m) => <Tag key={m} mono>{m}</Tag>)}</div>}
                {ROLE[x.name] && <p className={s.note} style={{ marginTop: 6 }}>{ROLE[x.name]}</p>}
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="Verification guarantees" icon={<ShieldCheck />}>
        <ul className={s.note} style={{ paddingLeft: 18, margin: 0 }}>
          <li>A finding exists only after its PoC Replay is re-executed and the success assertions hold (<code>verified: true</code>, ADR-003/004).</li>
          <li>The benign control request must pass, so an unreachable or logged-out target is inconclusive, never a finding.</li>
          <li>The AI planner is advisory: an answer that is not a valid permutation of the hypotheses is rejected automatically.</li>
          <li>Blind classes are confirmed only by an out-of-band callback to the listener above.</li>
        </ul>
      </Card>
    </div>
  );
}
