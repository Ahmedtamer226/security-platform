import { useMemo } from "react";
import { useBlueIncidents, useRedFindingsByRun, useRedRuns } from "../api/hooks";
import type { Finding } from "../api/contracts/finding";

/** Finished Red runs read for evidence (newest first). */
export const EVIDENCE_WINDOW = 20;

/**
 * The live Red and Blue evidence GRC consumes (M01-04 findings, M01-05 incidents): verified findings
 * Red has exported, and Blue's incidents. Used by the GRC workspace to show its real inputs.
 */
export function useEvidence() {
  const runs = useRedRuns();
  const ids = useMemo(() => (runs.data ?? []).filter((r) => r.status === "done").slice(0, EVIDENCE_WINDOW).map((r) => r.run_id), [runs.data]);
  const fv = useRedFindingsByRun(ids);
  const incidents = useBlueIncidents();
  const findings = useMemo(
    () => fv.data.flatMap(({ run_id, view }) => view.queued.map((f): Finding & { run_id: string } => ({ ...f, run_id }))),
    [fv.data],
  );
  return {
    red: { up: !runs.isError && runs.data !== undefined, pending: runs.isPending || fv.pending, runs: ids.length, findings },
    blue: { up: incidents.data !== undefined, pending: incidents.isPending, incidents: incidents.data ?? [] },
  };
}
