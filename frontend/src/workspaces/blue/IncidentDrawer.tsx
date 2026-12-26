import { useState } from "react";
import { Check, RotateCcw, ShieldCheck, Undo2, X } from "lucide-react";
import type { Incident, IncidentAction } from "../../api/blue";
import { useIncidentAction } from "../../api/hooks";
import { useAuth } from "../../app/auth/AuthContext";
import { LoginPanel } from "../../app/auth/LoginPanel";
import { useConfig } from "../../config/ConfigContext";
import { Button, CodeBlock, Drawer, KeyValue, Pill, Section, SeverityPill, Tabs, Tag, Timeline, downloadJson, useFeedback } from "../../design-system";
import { dayTime, fmtDuration } from "../../shared/derive";
import { allowedActions, resolvedAt } from "./derive";
import { KindPill, StagePill, TierPill } from "./shared";
import s from "./blue.module.css";

type Tab = "response" | "alerts" | "history" | "contract";

const ACTOR_COLOR = (actor = "") => (actor.startsWith("blue-soar") ? "var(--blue)" : actor.startsWith("blue-detector") ? "var(--purple)" : actor.startsWith("blue-retest") ? "var(--ok)" : "var(--warn)");

const ACTION_COPY: Record<IncidentAction, { label: string; title: string; danger?: boolean; needs?: "reason" | "note" }> = {
  approve: { label: "Approve containment", title: "Approve and execute containment?", danger: true },
  reject: { label: "Reject", title: "Reject containment?", needs: "reason" },
  rollback: { label: "Roll back", title: "Roll back the containment?", danger: true },
  retest: { label: "Retest PoCs", title: "Replay the related Red PoCs?" },
  resolve: { label: "Resolve", title: "Resolve the incident?", needs: "note" },
};
const ICON: Record<IncidentAction, React.ReactNode> = { approve: <Check />, reject: <X />, rollback: <Undo2 />, retest: <RotateCcw />, resolve: <ShieldCheck /> };

/** M07-01/02: the containment decision, human-in-the-loop actions and the incident's audit trail. */
export function IncidentDrawer({ incident: i, onClose, onOpenAlert }: { incident: Incident; onClose: () => void; onOpenAlert?: (id: string) => void }) {
  const [tab, setTab] = useState<Tab>("response");
  const [text, setText] = useState("");
  const fb = useFeedback();
  const cfg = useConfig();
  const act = useIncidentAction();
  const auth = useAuth();
  // Integrated mode: Blue records the signed-in GRC user, and only these roles may change containment.
  const integrated = cfg.mode === "integrated";
  const analyst = integrated ? (auth.user?.username ?? "not signed in") : cfg.analystId;
  const mayAct = !integrated || auth.role === "soc_analyst" || auth.role === "ciso";
  const allowed = allowedActions(i);
  const title = i.alerts[0]?.name ?? i.incident_id;

  const run = async (a: IncidentAction) => {
    const c = ACTION_COPY[a];
    if (c.needs === "reason" && !text.trim()) {
      fb.toast("Write the reason for rejecting first", "error");
      return;
    }
    const body =
      a === "approve" ? <>Blue will execute <b className="mono">{i.target ?? i.action}</b> on <b>{i.asset?.hostname ?? "the asset"}</b> (tier {i.asset?.criticality_tier ?? "?"}), recorded as <b className="mono">{analyst}</b>.</>
      : a === "rollback" ? <>Every containment rule of this incident will be removed from the lab proxy and drivers, recorded as <b className="mono">{analyst}</b>.</>
      : a === "retest" ? <>Blue checks the PoC of each related finding ({i.related_finding_ids.length}). Only a replay that really reaches the target is recorded, and only all <b>patched</b> resolves the incident. Without a live replayer the result is a prediction in the history.</>
      : a === "reject" ? <>No containment will run. Reason: “{text.trim()}”.</>
      : <>The incident is closed{text.trim() ? <> with the note “{text.trim()}”</> : " as verified clean"}.</>;
    if (!(await fb.confirm({ title: c.title, body, confirm: c.label, danger: c.danger }))) return;
    act.mutate(
      { id: i.incident_id, action: a, reason: a === "reject" ? text.trim() : undefined, note: a === "resolve" ? text.trim() : undefined },
      {
        onSuccess: () => { fb.toast(`${c.label}: done`, "ok"); setText(""); },
        onError: (e) => fb.toast(`${c.label} failed: ${e.message}`, "error"),
      },
    );
  };

  return (
    <Drawer
      title={title}
      onClose={onClose}
      subtitle={
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <StagePill incident={i} />
          {i.alerts[0] && <SeverityPill severity={i.alerts[0].severity} />}
          <span className="mono dim" style={{ fontSize: 12 }}>{i.incident_id} · rev {i.revision ?? 1}</span>
        </div>
      }
      actions={<Button variant="ghost" onClick={() => downloadJson(`incident-${i.incident_id}.json`, i.contract ?? i)}>Export</Button>}
    >
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "response", label: "Response" },
        { id: "alerts", label: "Alerts", count: i.alerts.length },
        { id: "history", label: "Audit trail", count: i.history.length },
        { id: "contract", label: "Incident v1.0" },
      ]} />
      {tab === "response" && (
        <>
          <KeyValue rows={[
            ["Asset", <>{i.asset?.hostname ?? "—"} <TierPill tier={i.asset?.criticality_tier} /></>],
            ["Planned action", <><Pill tone="info">{i.action ?? "—"}</Pill> <span className="mono dim">{i.target ?? ""}</span></>],
            ["Gate", i.gate ? <><Pill tone={i.gate.decision === "auto_execute" ? "ok" : "warn"}>{i.gate.decision.replace(/_/g, " ")}</Pill> <span className="dim">{i.gate.reason}</span></> : "—"],
            ["Approved by", <span className="mono">{i.approved_by ?? "—"}</span>],
            ["MTTD · MTTC · MTTR", `${fmtDuration(i.kpis.mttd_sec ?? null)} · ${fmtDuration(i.kpis.mttc_sec ?? null)} · ${fmtDuration(i.kpis.mttr_sec ?? null)}`],
            ["Resolved", dayTime(resolvedAt(i))],
            ["Sent to GRC (API-04)", i.last_post ? <>{i.last_post.queued ? <Pill tone="warn">queued</Pill> : <Pill tone={i.last_post.status && i.last_post.status < 300 ? "ok" : "bad"}>HTTP {i.last_post.status ?? "—"}</Pill>} <span className="dim">revision {i.last_post.revision ?? "—"}{i.last_post.error ? ` · ${i.last_post.error}` : ""}</span></> : "not sent"],
          ]} />
          <Section title={`Analyst actions · as ${analyst}`}>
            {allowed.length === 0 ? (
              <p className={s.note}>No action is available in this state.</p>
            ) : integrated && !auth.user ? (
              <>
                <p className={s.note}>Sign in with a SOC analyst or CISO account to approve or change containment.</p>
                <LoginPanel embedded />
              </>
            ) : !mayAct ? (
              <p className={s.note}>Your role ({auth.role}) may not change containment. Sign in as a SOC analyst or CISO.</p>
            ) : (
              <>
                {(allowed.includes("reject") || allowed.includes("resolve")) && (
                  <textarea
                    aria-label="Reason or note"
                    placeholder={allowed.includes("reject") ? "Reason (required to reject)" : "Resolution note (optional)"}
                    value={text}
                    maxLength={300}
                    onChange={(e) => setText(e.target.value)}
                    style={{ width: "100%", minHeight: 60, marginBottom: 10, background: "var(--surface-3)", color: "var(--ink)", border: "1px solid var(--line)", borderRadius: 9, padding: 9, font: "inherit", fontSize: 13, resize: "vertical" }}
                  />
                )}
                <div className={s.actions}>
                  {allowed.map((a) => (
                    <Button key={a} variant={a === "approve" ? "primary" : a === "rollback" ? "danger" : "default"} icon={ICON[a]} disabled={act.isPending} onClick={() => run(a)}>
                      {ACTION_COPY[a].label}
                    </Button>
                  ))}
                </div>
              </>
            )}
            <p className={s.note} style={{ marginTop: 10 }}>Containment on tier 1–2 assets always waits for a human; Blue records every action with the analyst ID.</p>
          </Section>
          {i.brief && (
            <Section title={`Incident brief (${i.brief_engine ?? "template"})`}>
              <p className={s.note}>{i.brief}</p>
            </Section>
          )}
          <Section title={`Containment drivers (${i.drivers.length})`}>
            {i.drivers.length === 0 ? <p className={s.note}>Nothing executed yet.</p> : i.drivers.map((d, k) => (
              <div key={k} style={{ marginBottom: 10 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
                  <b className="mono">{d.driver}</b>
                  <Pill tone={d.status === "executed" ? "ok" : d.status === "simulated" ? "slate" : "bad"}>{d.status}</Pill>
                  <span className="dim">{d.detail}</span>
                </div>
                {d.command != null && <CodeBlock>{typeof d.command === "string" ? d.command : JSON.stringify(d.command, null, 2)}</CodeBlock>}
              </div>
            ))}
          </Section>
          {(i.related_finding_ids.length > 0 || i.poc_retests.length > 0) && (
            <Section title="Related Red findings and retests">
              {i.related_finding_ids.map((f) => {
                const r = i.poc_retests.find((x) => x.finding_id === f);
                return (
                  <div key={f} style={{ display: "flex", gap: 8, alignItems: "center", padding: "3px 0" }}>
                    <span className="mono">{f}</span>
                    {r ? <><Pill tone={r.result === "patched" ? "ok" : r.result === "vulnerable" ? "bad" : "warn"}>{r.result}</Pill><span className="dim">control {r.control_check} · {dayTime(r.retested_at)}</span></> : <span className="dim">not retested</span>}
                  </div>
                );
              })}
            </Section>
          )}
        </>
      )}
      {tab === "alerts" && i.alerts.map((a) => (
        <Section key={a.alert_id} title={a.alert_id}>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <SeverityPill severity={a.severity} /><KindPill alert={a} /><b>{a.name}</b>
            {a.mitre_ids.map((m) => <Tag key={m} mono>{m}</Tag>)}
            <span style={{ flex: 1 }} />
            {onOpenAlert && <Button variant="ghost" onClick={() => onOpenAlert(a.alert_id)}>Open XAI</Button>}
          </div>
          {a.xai?.summary && <p className={s.note} style={{ marginTop: 6 }}>{a.xai.summary}</p>}
        </Section>
      ))}
      {tab === "history" && (
        <Timeline items={i.history.map((h, k) => ({ key: `${h.ts}-${k}`, color: ACTOR_COLOR(h.actor), title: <><b className="mono">{h.action}</b><span className="dim">{h.actor}</span></>, when: dayTime(h.ts), detail: h.detail ?? undefined }))} />
      )}
      {tab === "contract" && (i.contract ? <CodeBlock>{JSON.stringify(i.contract, null, 2)}</CodeBlock> : <p className={s.note}>No Incident v1.0 payload yet.</p>)}
    </Drawer>
  );
}
