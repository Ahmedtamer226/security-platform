import { useNavigate } from "react-router";
import { FileSearch, Flag, Rocket, ScanSearch } from "lucide-react";
import { Card, useFeedback } from "../../../design-system";
import { useIngest, useStartRun } from "../../../api/hooks";
import { useConfig } from "../../../config/ConfigContext";
import type { DashboardData } from "../useDashboardData";
import s from "../dashboard.module.css";

export function QuickActions({ d }: { d: DashboardData }) {
  const c = useConfig();
  const nav = useNavigate();
  const fb = useFeedback();
  const start = useStartRun();
  const ingest = useIngest();
  const busy = d.red.active.length > 0;

  const onStart = async () => {
    const ok = await fb.confirm({
      title: "Start a live lab campaign?",
      body: "Red runs recon and the attack engines against the isolated lab targets only (scope allowlist M04-01). The AI planner stays off; it can be turned on from Campaigns.",
      confirm: "Start campaign",
    });
    if (!ok) return;
    start.mutate(
      { noLlm: true },
      {
        onSuccess: (r) => fb.toast(`Campaign ${r.run_id} started`, "ok"),
        onError: (e) => fb.toast(`Could not start: ${e.message}`, "error"),
      },
    );
  };

  const onIngest = async () => {
    const ok = await fb.confirm({
      title: "Ingest lab logs?",
      body: "Blue parses its configured log directory, runs detection and opens incidents. Tier-1/2 containment still waits for an analyst.",
      confirm: "Ingest",
    });
    if (!ok) return;
    ingest.mutate(undefined, {
      onSuccess: (r) => {
        const n = Object.values(r.report?.parsed ?? {}).reduce((a, b) => a + b, 0);
        fb.toast(`Ingested ${n} events → ${r.incidents.length} incident(s)`, "ok");
      },
      onError: (e) => fb.toast(`Ingest failed: ${e.message}`, "error"),
    });
  };

  return (
    <Card title="Quick Actions" icon={<Rocket />}>
      <div className={s.qa}>
        <button className={s.red} onClick={onStart} disabled={!d.red.up || busy || start.isPending}>
          <Rocket />
          Start Assessment
          <small>{busy ? `run ${d.red.active[0]!.run_id} in progress` : "Red · live lab campaign"}</small>
        </button>
        <button onClick={onIngest} disabled={!d.blue.up || ingest.isPending}>
          <ScanSearch />
          {ingest.isPending ? "Ingesting…" : "Run Threat Scan"}
          <small>Blue · ingest lab logs</small>
        </button>
        <button className={s.purple} onClick={() => nav("/grc/exercises")} disabled={c.mode !== "integrated"} title={c.mode !== "integrated" ? "Needs the GRC backend (EX-01)" : undefined}>
          <Flag />
          Start Exercise
          <small>{c.mode === "integrated" ? "GRC · EX-01" : "GRC · awaiting backend"}</small>
        </button>
        <button onClick={() => nav("/red/findings")}>
          <FileSearch />
          View Findings
          <small>Red · evidence & SARIF</small>
        </button>
      </div>
    </Card>
  );
}
