import type { ReactNode } from "react";
import s from "./admin.module.css";

export function Field(props: { label: string; hint?: ReactNode; error?: string | null; children: ReactNode }) {
  return (
    <label className={s.field}>
      <span className={s.fieldLabel}>{props.label}</span>
      {props.children}
      {props.error ? <span className={s.fieldError} role="alert">{props.error}</span> : props.hint ? <span className={s.fieldHint}>{props.hint}</span> : null}
    </label>
  );
}
export const inputClass = (bad?: boolean) => `${s.input} ${bad ? s.inputBad : ""}`;

export function Dot({ up }: { up: boolean | null }) {
  return <span className={`${s.dot} ${up === true ? s.dotOk : up === false ? s.dotBad : ""}`} aria-label={up === true ? "up" : up === false ? "down" : "unknown"} />;
}
