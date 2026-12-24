import { useMemo } from "react";
import { useRedFindingsByRun, useRedRunRecords, useRedRuns } from "../../api/hooks";
import type { FindingRow } from "./derive";

/** How many finished runs the cross-run Red pages read (newest first). */
export const HISTORY_WINDOW = 20;

export function useRedHistory() {
  const runs = useRedRuns();
  const doneIds = useMemo(() => (runs.data ?? []).filter((r) => r.status === "done").slice(0, HISTORY_WINDOW).map((r) => r.run_id), [runs.data]);
  const records = useRedRunRecords(doneIds);
  const findings = useRedFindingsByRun(doneIds);
  const rows: FindingRow[] = useMemo(
    () =>
      findings.data.flatMap(({ run_id, view }) => [
        ...view.queued.map((f) => ({ ...f, run_id, export_state: "queued" as const })),
        ...view.rejected.map((f) => ({ ...f, run_id, export_state: "rejected" as const })),
      ]),
    [findings.data],
  );
  return { runs, doneIds, records, findings, rows };
}
