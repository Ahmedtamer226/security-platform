import { useState } from "react";
import { useAuth } from "../../../app/auth/AuthContext";
import { Flag, Inbox } from "lucide-react";
import { STANDALONE_EXERCISE } from "../../../api/grc";
import { useExerciseAction, useGrcExercise } from "../../../api/hooks";
import { useConfig } from "../../../config/ConfigContext";
import { AwaitingBackend, Button, Card, Loading, PageHeader, Pill, Stat, Stats, useFeedback } from "../../../design-system";
import { dayTime } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { Field, GrcBanner, inputClass } from "../shared";
import s from "../grc.module.css";

export default function ExercisesPage() {
  const canManage = useAuth().role === "admin";
  const c = useConfig();
  const ex = useGrcExercise();
  const act = useExerciseAction();
  const ev = useEvidence();
  const fb = useFeedback();
  const [name, setName] = useState("");
  const posts = ev.blue.incidents.map((i) => i.last_post).filter(Boolean);
  const delivered = posts.filter((p) => typeof p?.status === "number" && p.status >= 200 && p.status < 300).length;
  const queued = posts.filter((p) => p?.queued).length;

  const start = async () => {
    if (!(await fb.confirm({ title: "Start exercise", body: `GRC creates a new exercise "${name.trim()}". Red and Blue tag everything they send with its ID.`, confirm: "Start" }))) return;
    act.mutate({ kind: "start", name: name.trim() }, { onSuccess: () => { fb.toast("Exercise started", "ok"); setName(""); }, onError: (e) => fb.toast(`EX-01 failed: ${e.message}`, "error") });
  };
  const end = async (id: string) => {
    if (!(await fb.confirm({ title: "End exercise", body: "GRC closes the exercise; later findings and incidents are no longer tagged with it.", confirm: "End exercise", danger: true }))) return;
    act.mutate({ kind: "end", id }, { onSuccess: () => fb.toast("Exercise ended", "ok"), onError: (e) => fb.toast(`EX-01 failed: ${e.message}`, "error") });
  };

  return (
    <>
      <PageHeader title="Exercises & Intake" subtitle="The exercise every Red finding and Blue incident is tagged with, and what GRC has received from each." srs={["M01-03", "M01-04", "M01-05"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.grid2}>
          <Card title="Exercise (EX-01)" icon={<Flag />}>
            {c.mode === "standalone" ? (
              <>
                <Pill tone="slate">standalone</Pill>
                <p className={s.note} style={{ marginTop: 8 }}>GRC is the only creator of exercise IDs. Standalone services use the fixed fixture ID:</p>
                <div className="mono" style={{ fontSize: 12, marginTop: 6 }}>{STANDALONE_EXERCISE}</div>
                <p className={s.note} style={{ marginTop: 8 }}>Switch to integrated mode in Administration to start and end exercises here.</p>
              </>
            ) : ex.isPending ? <Loading compact /> : ex.data ? (
              <>
                <Pill tone="ok" dot>{ex.data.status}</Pill> <b>{ex.data.name ?? "exercise"}</b>
                <div className="mono dim" style={{ fontSize: 12, marginTop: 8 }}>{ex.data.exercise_run_id}</div>
                <div className="faint" style={{ fontSize: 12 }}>started {dayTime(ex.data.started_at)} UTC</div>
                {canManage && <div style={{ marginTop: 12 }}><Button variant="danger" disabled={act.isPending} onClick={() => end(ex.data!.exercise_run_id)}>End exercise</Button></div>}
              </>
            ) : !canManage ? <p>No active exercise. An administrator can start one.</p> : (
              <>
                <AwaitingBackend compact port="EX-01" title="No active exercise">Start one to tag Red and Blue traffic.</AwaitingBackend>
                <div style={{ marginTop: 12 }}>
                  <Field label="Exercise name" error={name && name.trim().length < 3 ? "At least 3 characters" : null}>
                    <input className={inputClass(!!name && name.trim().length < 3)} value={name} onChange={(e) => setName(e.target.value)} />
                  </Field>
                  <div className={s.formFoot}><Button variant="primary" disabled={name.trim().length < 3 || act.isPending} onClick={start}>Start exercise</Button></div>
                </div>
              </>
            )}
          </Card>
          <Card title="Intake" icon={<Inbox />} subtitle="what Red and Blue sent to GRC · live">
            <Stats>
              <Stat label="Verified findings exported (M01-04)" value={ev.red.pending ? "…" : ev.red.up ? ev.red.findings.length : "—"} hint={`Red's export queue, last ${ev.red.runs} runs`} />
              <Stat label={c.mode === "standalone" ? "Incidents logged locally (M01-05)" : "Incidents delivered (M01-05)"} value={ev.blue.pending ? "…" : ev.blue.up ? delivered : "—"} hint={c.mode === "standalone" ? "Blue's fixture GRC wrote them to its sent log; nothing reached GRC" : "API-04 answered 2xx"} />
              <Stat label="Incidents queued" value={ev.blue.pending ? "…" : ev.blue.up ? queued : "—"} hint="held by Blue until GRC is reachable" />
            </Stats>
            <p className={s.note} style={{ marginTop: 10 }}>Counts come from Red and Blue themselves; what GRC accepted is listed through API-03R once GRC runs.</p>
          </Card>
        </div>
      </div>
    </>
  );
}
