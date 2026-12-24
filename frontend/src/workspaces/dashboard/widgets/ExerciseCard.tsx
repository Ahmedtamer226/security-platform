import { Flag } from "lucide-react";
import { AwaitingBackend, Card, Loading, Pill } from "../../../design-system";
import { useConfig } from "../../../config/ConfigContext";
import { useGrcExercise } from "../../../api/hooks";
import { STANDALONE_EXERCISE } from "../../../api/grc";
import { dayTime } from "../../../shared/derive";
import type { DashboardData } from "../useDashboardData";


/** M01-03: the exercise every Red request and Blue incident is tagged with. */
export function ExerciseCard({ d }: { d: DashboardData }) {
  const c = useConfig();
  const ex = useGrcExercise();
  const fromRed = d.red.records.find((r) => r.campaign_run?.exercise_run_id)?.campaign_run?.exercise_run_id;
  return (
    <Card title="Exercise" icon={<Flag />} subtitle="M01-03 correlation">
      {c.mode === "integrated" ? (
        ex.isPending ? (
          <Loading compact />
        ) : ex.data ? (
          <div>
            <Pill tone="ok" dot>{ex.data.status}</Pill> <b>{ex.data.name ?? "exercise"}</b>
            <div className="mono dim" style={{ fontSize: 12, marginTop: 8 }}>{ex.data.exercise_run_id}</div>
            <div className="faint" style={{ fontSize: 12 }}>started {dayTime(ex.data.started_at)} UTC</div>
          </div>
        ) : (
          <AwaitingBackend compact port="EX-01" title="No active exercise">Start one from the GRC workspace (EX-01).</AwaitingBackend>
        )
      ) : (
        <div>
          <Pill tone="slate">standalone</Pill>
          <div className="dim" style={{ fontSize: 12.5, marginTop: 8 }}>
            GRC is the only creator of exercise IDs. Standalone services use the fixed fixture ID:
          </div>
          <div className="mono" style={{ fontSize: 12, marginTop: 6 }}>{fromRed ?? STANDALONE_EXERCISE}</div>
          <div className="faint" style={{ fontSize: 11.5, marginTop: 8 }}>Exercise start/end (EX-01) opens with the GRC backend.</div>
        </div>
      )}
    </Card>
  );
}
