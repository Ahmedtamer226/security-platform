import { useMemo } from "react";
import { useBlueAlerts, useBlueIncidents, useHealth, useRedFindings, useRedRunRecords, useRedRuns } from "../../api/hooks";

/** How many finished campaign runs feed the dashboard (newest first). */
export const RUN_WINDOW = 20;

export function useDashboardData() {
  const redUp = useHealth("red");
  const blueUp = useHealth("blue");
  const runs = useRedRuns();
  const finished = useMemo(
    () => (runs.data ?? []).filter((r) => r.status === "done" || r.status === "error").slice(0, RUN_WINDOW).map((r) => r.run_id),
    [runs.data],
  );
  const doneIds = useMemo(() => (runs.data ?? []).filter((r) => r.status === "done").slice(0, RUN_WINDOW).map((r) => r.run_id), [runs.data]);
  const records = useRedRunRecords(finished);
  const findings = useRedFindings(doneIds);
  const alerts = useBlueAlerts();
  const incidents = useBlueIncidents();

  const verifiedFindings = useMemo(() => findings.data.flatMap((f) => f.queued), [findings.data]);

  return {
    red: {
      up: redUp.data,
      checking: redUp.isPending,
      runs,
      records: records.data,
      recordsPending: records.pending,
      findings: verifiedFindings,
      findingsPending: findings.pending,
      active: (runs.data ?? []).filter((r) => ["queued", "recon", "campaign"].includes(r.status)),
    },
    blue: {
      up: blueUp.data,
      checking: blueUp.isPending,
      alerts,
      incidents,
    },
  };
}

export type DashboardData = ReturnType<typeof useDashboardData>;
