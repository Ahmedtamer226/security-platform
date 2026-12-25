import type { ReactNode } from "react";
import { CircleAlert, Inbox, PlugZap, ServerOff, ShieldX } from "lucide-react";
import s from "./ds.module.css";

export function Loading({ label = "Loading…", compact }: { label?: string; compact?: boolean }) {
  return (
    <div className={`${s.state} ${compact ? s.stateCompact : ""}`} role="status">
      <span className={s.spin} />
      <span>{label}</span>
    </div>
  );
}

export function Skeleton({ lines = 3 }: { lines?: number }) {
  return (
    <div style={{ display: "grid", gap: 10, padding: "6px 0" }} aria-hidden>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className={s.skeleton} style={{ width: `${90 - i * 14}%` }} />
      ))}
    </div>
  );
}

export function EmptyState({ title, children, compact }: { title: string; children?: ReactNode; compact?: boolean }) {
  return (
    <div className={`${s.state} ${compact ? s.stateCompact : ""}`}>
      <Inbox />
      <div className={s.stateTitle}>{title}</div>
      {children && <div>{children}</div>}
    </div>
  );
}

export function ErrorState({ error, compact }: { error: unknown; compact?: boolean }) {
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div className={`${s.state} ${s.down} ${compact ? s.stateCompact : ""}`} role="alert">
      <CircleAlert />
      <div className={s.stateTitle}>Could not load this data</div>
      <div>{msg}</div>
    </div>
  );
}

/** A backing service did not answer its /health check. */
export function ServiceDown({ service, url, hint, compact }: { service: string; url: string; hint?: ReactNode; compact?: boolean }) {
  return (
    <div className={`${s.state} ${s.down} ${compact ? s.stateCompact : ""}`} role="alert">
      <ServerOff />
      <div className={s.stateTitle}>{service} service is not reachable</div>
      <div>
        No answer from <code>{url}</code>. {hint}
      </div>
    </div>
  );
}

/**
 * The feature's backend is not available yet. Shows which integration port the page is wired
 * to, so connecting it later is an adapter change only. Never paired with made-up numbers.
 */
export function AwaitingBackend(props: {
  port: string;
  srs?: string[];
  children?: ReactNode;
  compact?: boolean;
  title?: string;
}) {
  return (
    <div className={`${s.state} ${s.awaiting} ${props.compact ? s.stateCompact : ""}`}>
      <PlugZap />
      <span className={s.awaitingBadge}>Awaiting backend integration</span>
      {props.title && <div className={s.stateTitle}>{props.title}</div>}
      {props.children && <div>{props.children}</div>}
      <div className={s.port}>
        port {props.port}
        {props.srs && props.srs.length > 0 && ` · ${props.srs.join(", ")}`}
      </div>
    </div>
  );
}

/**
 * The caller is authenticated but their role may not perform this action. Mirrors the backend's
 * 403: the UI hides what a role cannot use, but authorization is always enforced server-side.
 */
export function Unauthorized({
  role,
  need,
  compact,
}: {
  role?: string | null;
  need?: ReactNode;
  compact?: boolean;
}) {
  return (
    <div className={`${s.state} ${s.down} ${compact ? s.stateCompact : ""}`} role="alert">
      <ShieldX />
      <div className={s.stateTitle}>Not authorized for this area</div>
      <div>
        {role ? (
          <>
            Your role <code>{role}</code> cannot access it.{" "}
          </>
        ) : null}
        {need ?? "A role with the required permission is needed. Access control is enforced by the GRC backend."}
      </div>
    </div>
  );
}

/** Marks data that comes from a committed fixture file rather than a live service. */
export function FixtureBadge() {
  return (
    <span className={s.fixture} title="From a committed fixture file, not a live service">
      Fixture
    </span>
  );
}
