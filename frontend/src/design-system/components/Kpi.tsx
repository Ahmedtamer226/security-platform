import type { CSSProperties, ReactNode } from "react";
import { Link } from "react-router";
import { ArrowRight } from "lucide-react";
import s from "./ds.module.css";
import { Sparkline } from "./Chart";

const TONES = {
  red: ["var(--red)", "var(--red-soft)"],
  blue: ["var(--blue)", "var(--blue-soft)"],
  purple: ["var(--purple)", "var(--purple-soft)"],
  green: ["var(--green)", "var(--green-soft)"],
  amber: ["var(--amber)", "var(--amber-soft)"],
} as const;
export type KpiTone = keyof typeof TONES;
/** Canvas (ECharts) cannot resolve CSS variables, so charts get the literal token values. */
const HEX: Record<KpiTone, string> = { red: "#f0444f", blue: "#3b82f6", purple: "#a259f7", green: "#22c55e", amber: "#f5b423" };

const toneStyle = (tone: KpiTone) => ({ "--tone": TONES[tone][0], "--tone-soft": TONES[tone][1] }) as CSSProperties;

/** Hero KPI tile (dashboard). `value` is shown as given: pass "—" when there is no real number. */
export function KpiTile(props: {
  tone: KpiTone;
  label: string;
  value: ReactNode;
  caption: ReactNode;
  icon: ReactNode;
  to?: string;
  spark?: number[];
}) {
  const body = (
    <>
      <div className={s.kpiRow}>
        <div className={s.kpiIcon}>{props.icon}</div>
        <div className={s.kpiLabel}>{props.label}</div>
        {props.to && (
          <div className={s.kpiGo} aria-hidden>
            <ArrowRight />
          </div>
        )}
      </div>
      <div className={s.kpiValue}>{props.value}</div>
      <div className={s.kpiCaption}>{props.caption}</div>
      {props.spark && props.spark.length > 1 && (
        <div className={s.kpiSpark}>
          <Sparkline values={props.spark} color={HEX[props.tone]} />
        </div>
      )}
    </>
  );
  return props.to ? (
    <Link to={props.to} className={s.kpi} style={toneStyle(props.tone)} aria-label={`${props.label}: open`}>
      {body}
    </Link>
  ) : (
    <div className={s.kpi} style={toneStyle(props.tone)}>
      {body}
    </div>
  );
}

export function Stats({ children }: { children: ReactNode }) {
  return <div className={s.stats}>{children}</div>;
}

export function Stat(props: { label: string; value: ReactNode; tone?: string; hint?: ReactNode }) {
  return (
    <div className={s.stat} style={{ "--tone": props.tone ?? "var(--slate)" } as CSSProperties}>
      <div className={s.statValue}>{props.value}</div>
      <div className={s.statLabel}>{props.label}</div>
      {props.hint && <div className={s.statHint}>{props.hint}</div>}
    </div>
  );
}
