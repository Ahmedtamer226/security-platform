import { useMemo } from "react";
import { useBlueAlerts, useBlueIncidents, useBlueMetrics, useRedRunRecords, useRedRuns, useRedServices } from "../../api/hooks";

/** Finished Red runs the admin pages read (newest first). */
export const ADMIN_WINDOW = 20;

export function useRedRecords() {
  const runs = useRedRuns();
  const ids = useMemo(() => (runs.data ?? []).filter((r) => r.status === "done" || r.status === "error").slice(0, ADMIN_WINDOW).map((r) => r.run_id), [runs.data]);
  const records = useRedRunRecords(ids);
  return { up: runs.data !== undefined, pending: runs.isPending || records.pending, records: records.data };
}

export function useModelData() {
  const red = useRedRecords();
  const services = useRedServices();
  const metrics = useBlueMetrics();
  const alerts = useBlueAlerts();
  const incidents = useBlueIncidents();
  const ollama = services.data?.find((s) => s.kind === "llm");
  const triageEngines = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of alerts.data ?? []) if (a.triage_engine) m.set(a.triage_engine, (m.get(a.triage_engine) ?? 0) + 1);
    return [...m.entries()];
  }, [alerts.data]);
  const shapEngines = useMemo(() => [...new Set((alerts.data ?? []).map((a) => a.xai?.shap_engine).filter((x): x is string => !!x))], [alerts.data]);
  const novel = (alerts.data ?? []).filter((a) => a.ml?.novel).length;
  const lowConf = (alerts.data ?? []).filter((a) => a.low_confidence).length;
  return { red, services, ollama, metrics, alerts, incidents, triageEngines, shapEngines, novel, lowConf };
}
