import type { ReactNode } from "react";
import s from "./ds.module.css";

export type Tone = "critical" | "high" | "medium" | "low" | "info" | "ok" | "warn" | "bad" | "slate" | "purple";

export function Pill({ tone = "slate", dot, children, title }: { tone?: Tone; dot?: boolean; children: ReactNode; title?: string }) {
  return (
    <span className={`${s.pill} ${s[`t-${tone}`] ?? ""}`} title={title}>
      {dot && <i />}
      {children}
    </span>
  );
}

export type Severity = "critical" | "high" | "medium" | "low";

export function SeverityPill({ severity }: { severity: string }) {
  const tone: Tone = (["critical", "high", "medium", "low"] as const).includes(severity as Severity)
    ? (severity as Severity)
    : "slate";
  return <Pill tone={tone}>{severity}</Pill>;
}
