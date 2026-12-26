import { useMemo } from "react";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { useConfig } from "../config/ConfigContext";
import { useAuth } from "../app/auth/AuthContext";
import { healthy } from "./http";
import { redApi, type RunRecord } from "./red";
import { blueApi, IngestReport, type IncidentAction } from "./blue";
import { grcApi } from "./grc";

export type ServiceName = "red" | "blue" | "grc";

export function useApis() {
  const c = useConfig();
  const { token } = useAuth();
  return useMemo(
    () => ({
      red: redApi(c.urls.red, c.serviceToken, token),
      blue: blueApi(c.urls.blue, c.analystToken, token),
      grc: grcApi(c.urls.grc, token),
    }),
    [c.urls.red, c.urls.blue, c.urls.grc, c.analystToken, c.serviceToken, token],
  );
}

export function useHealth(service: ServiceName) {
  const c = useConfig();
  return useQuery({
    queryKey: ["health", service, c.urls[service]],
    queryFn: () => healthy(c.urls[service]),
    // Standalone mode never calls GRC (Standards §3); the start-up mode probe is the only check.
    enabled: service !== "grc" || c.mode === "integrated",
    refetchInterval: c.pollMs,
  });
}

/** Data queries run only while their service's /health answers, so a down service is one clear state. */
function useLive(service: ServiceName) {
  const h = useHealth(service);
  return h.data === true;
}

export function useRedRuns() {
  const api = useApis();
  const c = useConfig();
  return useQuery({ queryKey: ["red", "runs"], queryFn: api.red.runs, enabled: useLive("red"), refetchInterval: c.pollMs });
}

export function useRedServices() {
  const api = useApis();
  const c = useConfig();
  return useQuery({ queryKey: ["red", "services"], queryFn: api.red.services, enabled: useLive("red"), refetchInterval: c.pollMs * 2 });
}

const FINAL = new Set(["done", "error"]);

/** Full records of finished runs (finished records never change, so they are cached for good). */
export function useRedRunRecords(ids: string[]) {
  const api = useApis();
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: ["red", "run", id],
      queryFn: () => api.red.run(id),
      staleTime: Infinity,
    })),
    combine: (rs) => ({ data: rs.map((r) => r.data).filter((d): d is RunRecord => !!d && FINAL.has(d.status)), pending: rs.some((r) => r.isPending) }),
  });
}

export function useRedFindings(ids: string[]) {
  const api = useApis();
  return useQueries({
    queries: ids.map((id) => ({ queryKey: ["red", "findings", id], queryFn: () => api.red.findings(id), staleTime: Infinity })),
    combine: (rs) => ({ data: rs.flatMap((r) => (r.data ? [r.data] : [])), pending: rs.some((r) => r.isPending) }),
  });
}

/** Findings per run, keeping which run each view came from. */
export function useRedFindingsByRun(ids: string[]) {
  const api = useApis();
  return useQueries({
    queries: ids.map((id) => ({ queryKey: ["red", "findings", id], queryFn: () => api.red.findings(id), staleTime: Infinity })),
    combine: (rs) => ({
      data: rs.flatMap((r, i) => (r.data ? [{ run_id: ids[i]!, view: r.data }] : [])),
      errors: rs.flatMap((r, i) => (r.error ? [{ run_id: ids[i]!, error: r.error }] : [])),
      pending: rs.some((r) => r.isPending),
    }),
  });
}

const ACTIVE = new Set(["queued", "recon", "campaign"]);

/** One run; polls every 1.5 s while it is still running, then caches it for good. */
export function useRedRun(id: string | null | undefined) {
  const api = useApis();
  return useQuery({
    queryKey: ["red", "run", id],
    queryFn: () => api.red.run(id!),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.status) ? 1500 : false),
    staleTime: (q) => (q.state.data && FINAL.has(q.state.data.status) ? Infinity : 0),
  });
}

export function useRedRecon(id: string | null | undefined) {
  const api = useApis();
  return useQuery({ queryKey: ["red", "recon", id], queryFn: () => api.red.recon(id!), enabled: !!id, staleTime: Infinity, retry: false });
}

export function useRedScope() {
  const api = useApis();
  return useQuery({ queryKey: ["red", "scope"], queryFn: api.red.scope, enabled: useLive("red"), staleTime: 60_000 });
}

export function useBlueAlerts() {
  const api = useApis();
  const c = useConfig();
  return useQuery({ queryKey: ["blue", "alerts"], queryFn: api.blue.alerts, enabled: useLive("blue"), refetchInterval: c.pollMs });
}

export function useBlueIncidents() {
  const api = useApis();
  const c = useConfig();
  return useQuery({ queryKey: ["blue", "incidents"], queryFn: api.blue.incidents, enabled: useLive("blue"), refetchInterval: c.pollMs });
}

export function useGrcExercise() {
  const { user } = useAuth();
  const api = useApis();
  const c = useConfig();
  const live = useLive("grc"); // called unconditionally (rules of hooks)
  return useQuery({
    queryKey: ["grc", "exercise", c.urls.grc, user?.user_id],
    queryFn: api.grc.activeExercise,
    enabled: c.mode === "integrated" && live && !!user,
    retry: false,
  });
}

/** EX-01 start/end (documented in Standards §3); only reachable in integrated mode. */
export function useExerciseAction() {
  const api = useApis();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (a: { kind: "start"; name: string } | { kind: "end"; id: string }) =>
      a.kind === "start" ? api.grc.startExercise(a.name) : api.grc.endExercise(a.id),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["grc", "exercise"] }),
  });
}

/** API-01 asset profiles: integrated mode only (standalone never calls GRC). */
export function useGrcAssets() {
  const { user } = useAuth();
  const api = useApis();
  const c = useConfig();
  const live = useLive("grc");
  return useQuery({
    queryKey: ["grc", "assets", c.urls.grc, user?.user_id],
    queryFn: async () => {
      const r = await api.grc.assets();
      return Array.isArray(r) ? r : [r];
    },
    enabled: c.mode === "integrated" && live && !!user,
    staleTime: 60_000,
    retry: false,
  });
}

export function useStartRun() {
  const api = useApis();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: api.red.startRun,
    onSuccess: (r) => {
      qc.setQueryData(["red", "run", r.run_id], { ...r, audit: [], log_tail: [], campaign_run: null });
      void qc.invalidateQueries({ queryKey: ["red", "runs"] });
    },
  });
}

export function useBlueContainment() {
  const api = useApis();
  const c = useConfig();
  return useQuery({ queryKey: ["blue", "containment"], queryFn: api.blue.containment, enabled: useLive("blue"), refetchInterval: c.pollMs });
}

export function useBlueMetrics() {
  const api = useApis();
  return useQuery({ queryKey: ["blue", "metrics"], queryFn: api.blue.metrics, enabled: useLive("blue"), staleTime: 5 * 60_000 });
}

/** Approve / reject / roll back / retest / resolve, as the configured analyst. */
export function useIncidentAction() {
  const api = useApis();
  const c = useConfig();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { id: string; action: IncidentAction; reason?: string; note?: string }) =>
      api.blue.act(v.id, v.action, { analyst_id: c.analystId, reason: v.reason ?? "", note: v.note ?? "" }),
    onSettled: () => qc.invalidateQueries({ queryKey: ["blue"] }),
  });
}

const LAST_INGEST = "secplat.lastIngest";

/** The last ingest report this browser received (Blue keeps no ingest history endpoint). */
export function readLastIngest(): { at: string; report: IngestReport | null } | null {
  try {
    const v = JSON.parse(localStorage.getItem(LAST_INGEST) ?? "null") as { at?: unknown; report?: unknown } | null;
    if (!v || typeof v.at !== "string") return null;
    const r = IngestReport.nullable().safeParse(v.report ?? null);
    return r.success ? { at: v.at, report: r.data } : null;
  } catch {
    return null;
  }
}

export function useIngest() {
  const api = useApis();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: api.blue.ingest,
    onSuccess: (r) => {
      localStorage.setItem(LAST_INGEST, JSON.stringify({ at: new Date().toISOString(), report: r.report }));
      void qc.invalidateQueries({ queryKey: ["blue"] });
    },
  });
}
