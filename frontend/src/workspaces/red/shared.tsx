import { useEffect, useMemo, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import type { RunSummary } from "../../api/red";
import { useHealth, useRedRuns } from "../../api/hooks";
import { useConfig } from "../../config/ConfigContext";
import { EmptyState, ErrorState, Loading, Pill, Select, ServiceDown, type Tone } from "../../design-system";
import { dayTime } from "../../shared/derive";

export const STATUS_TONE: Record<string, Tone> = { queued: "slate", recon: "info", campaign: "info", done: "ok", error: "bad" };

export function RunStatusPill({ status }: { status: string }) {
  const live = status === "queued" || status === "recon" || status === "campaign";
  return (
    <Pill tone={STATUS_TONE[status] ?? "slate"} dot={live}>
      {status}
    </Pill>
  );
}

/** Renders children only while the Red API answers; otherwise one clear "service down" state. */
export function RedGate({ children }: { children: ReactNode }) {
  const h = useHealth("red");
  const c = useConfig();
  if (h.isPending) return <Loading label="Checking the Red API…" />;
  if (h.data !== true)
    return (
      <ServiceDown
        service="Red Team API"
        url={c.urls.red}
        hint={<>Start it with <code className="mono">python -m red_team.service</code> (port 8912), or change the URL in Admin → Settings.</>}
      />
    );
  return <>{children}</>;
}

/**
 * The run a page shows, kept in the URL (`?run=`), so a link to a page is a link to a run.
 * Defaults to the newest run that `filter` accepts.
 */
export function useSelectedRun(filter: (r: RunSummary) => boolean = (r) => r.status === "done") {
  const runs = useRedRuns();
  const [params, setParams] = useSearchParams();
  const eligible = useMemo(() => (runs.data ?? []).filter(filter), [runs.data, filter]);
  const wanted = params.get("run");
  const selected = eligible.find((r) => r.run_id === wanted) ?? eligible[0] ?? null;
  useEffect(() => {
    if (wanted && runs.data && !eligible.some((r) => r.run_id === wanted)) {
      setParams((p) => { p.delete("run"); return p; }, { replace: true });
    }
  }, [wanted, eligible, runs.data, setParams]);
  const select = (id: string) => setParams((p) => { p.set("run", id); return p; }, { replace: true });
  return { runs, eligible, selected, select };
}

export function RunPicker({ sel }: { sel: ReturnType<typeof useSelectedRun> }) {
  if (sel.eligible.length === 0 || !sel.selected) return null;
  return (
    <Select
      label="Run"
      value={sel.selected.run_id}
      onChange={sel.select}
      options={sel.eligible.map((r) => ({
        value: r.run_id,
        label: `${r.run_id} · ${dayTime(r.started_at)} · ${r.status}${r.no_llm ? " · no-LLM" : ""}`,
      }))}
    />
  );
}

/** Loading / error / "no runs yet" handling shared by every run-based page. */
export function RunsState({ sel, what }: { sel: ReturnType<typeof useSelectedRun>; what: string }) {
  if (sel.runs.isPending) return <Loading />;
  if (sel.runs.isError) return <ErrorState error={sel.runs.error} />;
  if (!sel.selected)
    return (
      <EmptyState title="No completed campaign run yet">
        {what} comes from a finished run. Start one from <Link to="/red/campaigns">Campaigns</Link>.
      </EmptyState>
    );
  return null;
}

/** For data the Red engine holds but no Red API route exposes yet (adding one needs approval). */
export function NotExposed({ what, children }: { what: string; children?: ReactNode }) {
  return (
    <EmptyState title={`${what}: not exposed by the Red API yet`} compact>
      {children ?? "The engine keeps this internally. Showing it needs an additive read-only route on run_api.py, which is pending approval. Nothing is simulated here."}
    </EmptyState>
  );
}

export const short = (id: string, n = 8) => (id.length > n + 1 ? `${id.slice(0, n)}…` : id);
