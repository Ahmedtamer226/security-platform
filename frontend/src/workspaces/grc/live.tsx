import { useEffect, useMemo, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import type { ColumnDef, SortingState } from "@tanstack/react-table";
import { ApiError } from "../../api/http";
import { grcReadApi, type GrcReadApi } from "../../api/grc-read";
import type { PortId } from "../../api/ports/registry";
import { useConfig } from "../../config/ConfigContext";
import { useAuth } from "../../app/auth/AuthContext";
import { Card, DataTable, EmptyState, ErrorState, Loading, Unauthorized } from "../../design-system";
import { PortCard } from "./shared";
import s from "./grc.module.css";

/**
 * Ports wired to a live GRC READ in Increment 2. This is separate from the adapter's
 * `CONNECTED_PORTS` (which gates mutating submit buttons and stays empty this increment), so
 * read panels go live while save / generate / decide stay disabled.
 */
export const READ_PORTS: ReadonlySet<PortId> = new Set<PortId>([
  "grc.posture",
  "grc.risks",
  "grc.regulations",
  "grc.policies",
  "grc.mapping",
  "grc.treatment",
  "grc.approvals",
  "grc.ai-governance",
  "grc.bia",
  "grc.breach",
  "grc.aar",
]);
export const isReadConnected = (p: PortId) => READ_PORTS.has(p);

export type GrcRead<T> = {
  enabled: boolean;
  isLoading: boolean;
  data: T | undefined;
  error: unknown;
  httpStatus: number | null;
};

/**
 * React-Query read against GRC, authorized with the Increment-1 Bearer token. Disabled in
 * standalone mode, without a session, or for an unbound port, so no GRC request is made then. A
 * 401 clears the session (the GRC guard then shows sign-in); 403 is surfaced to the panel.
 */
export function useGrcRead<T>(port: PortId, key: string, fn: (api: GrcReadApi) => Promise<T>): GrcRead<T> {
  const c = useConfig();
  const auth = useAuth();
  const token = auth.token ?? "";
  const api = useMemo(() => grcReadApi(c.urls.grc, token), [c.urls.grc, token]);
  const enabled = c.mode === "integrated" && !!token && isReadConnected(port);
  const q = useQuery({
    queryKey: ["grc-read", port, key, token ? "auth" : "anon"],
    queryFn: () => fn(api),
    enabled,
    retry: false,
    refetchInterval: c.pollMs,
    staleTime: 10_000,
  });
  const httpStatus = q.error instanceof ApiError ? q.error.status : null;
  useEffect(() => {
    if (httpStatus === 401) auth.onAuthError(401);
  }, [httpStatus, auth]);
  return { enabled, isLoading: q.isLoading, data: q.data, error: q.error, httpStatus };
}

/** Render a live read's states uniformly: loading / 401 / 403 / error / empty / data. */
export function LiveBody<T>(props: { query: GrcRead<T>; empty: string; children: (data: T) => ReactNode }) {
  const q = props.query;
  if (q.isLoading) return <Loading compact />;
  if (q.error) {
    if (q.httpStatus === 401) return <Loading compact label="Session expired — signing in again…" />;
    if (q.httpStatus === 403) return <Unauthorized compact need="This account's role may not read this GRC area." />;
    return <ErrorState error={q.error} compact />;
  }
  if (q.data === undefined) return <Loading compact />;
  if (Array.isArray(q.data) && q.data.length === 0) return <EmptyState compact title={props.empty} />;
  return <>{props.children(q.data)}</>;
}

/** Small "live" marker shown on a panel reading real GRC data (distinct from the submit-gate tag). */
export function LiveTag() {
  return (
    <span className={`${s.portTag} ${s.portTagOn}`} title="live GRC data (read-only)">
      <i />
      live
    </span>
  );
}

/**
 * A panel backed by a live GRC list read. Until the port is read-bound (or in standalone / signed
 * out) it falls back to the awaiting-backend layout and makes no request. Never shows sample rows.
 */
export function LivePortTable<T>(props: {
  port: PortId;
  title: ReactNode;
  icon?: ReactNode;
  query: GrcRead<T[]>;
  columns: ColumnDef<T, any>[];
  emptyTitle: string;
  what: ReactNode;
  initialSort?: SortingState;
  columnsHint?: string[];
}) {
  if (!props.query.enabled) {
    return <PortCard port={props.port} title={props.title} icon={props.icon} what={props.what} columns={props.columnsHint} />;
  }
  return (
    <Card title={props.title} icon={props.icon} actions={<LiveTag />} flush>
      <div style={{ padding: 2 }}>
        <LiveBody query={props.query} empty={props.emptyTitle}>
          {(rows) => <DataTable data={rows} columns={props.columns} initialSort={props.initialSort} />}
        </LiveBody>
      </div>
    </Card>
  );
}
