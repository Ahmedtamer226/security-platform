import { useEffect, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import s from "./ds.module.css";
import { Button } from "./Button";

/**
 * Right-hand detail panel (Esc or click outside closes it). Portalled to <body> so no page-level
 * stacking context (animations, transforms) can draw over it.
 */
export function Drawer(props: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") props.onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [props.onClose]);
  return createPortal(
    <>
      <div className={s.drawerOverlay} onClick={props.onClose} />
      <aside className={s.drawer} role="dialog" aria-modal="true" aria-label={typeof props.title === "string" ? props.title : "Details"}>
        <header className={s.drawerHead}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2>{props.title}</h2>
            {props.subtitle && <div style={{ marginTop: 6 }}>{props.subtitle}</div>}
          </div>
          {props.actions}
          <Button variant="ghost" onClick={props.onClose} aria-label="Close" icon={<X />} />
        </header>
        <div className={s.drawerBody}>{props.children}</div>
      </aside>
    </>,
    document.body,
  );
}

export function Tabs<T extends string>(props: { tabs: { id: T; label: ReactNode; count?: number }[]; value: T; onChange: (id: T) => void }) {
  return (
    <div className={s.tabs} role="tablist">
      {props.tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={t.id === props.value} className={`${s.tab} ${t.id === props.value ? s.tabOn : ""}`} onClick={() => props.onChange(t.id)}>
          {t.label}
          {t.count !== undefined && <span className={s.tabCount}>{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export type TimelineItem = { key: string; color: string; title: ReactNode; when?: string; detail?: ReactNode };
export function Timeline({ items }: { items: TimelineItem[] }) {
  return (
    <ol className={s.timeline}>
      {items.map((i) => (
        <li key={i.key} style={{ "--dotc": i.color } as React.CSSProperties}>
          <div className={s.tlHead}>
            {i.title}
            {i.when && <span className={s.tlWhen}>{i.when}</span>}
          </div>
          {i.detail && <div className={s.tlDetail}>{i.detail}</div>}
        </li>
      ))}
    </ol>
  );
}

export function KeyValue({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return (
    <dl className={s.kv}>
      {rows.map(([k, v], i) => (
        <div key={i} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className={s.section}>
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <h4 className={s.sectionTitle}>{title}</h4>
        <span style={{ flex: 1 }} />
        {actions}
      </div>
      {children}
    </section>
  );
}

export function CodeBlock({ children }: { children: string }) {
  return <pre className={`${s.code} mono`}>{children}</pre>;
}

export function Tag({ children, mono, title }: { children: ReactNode; mono?: boolean; title?: string }) {
  return (
    <span className={`${s.tag} ${mono ? "mono" : ""}`} title={title}>
      {children}
    </span>
  );
}

export type StepState = "done" | "now" | "todo" | "fail";
export function Stepper({ steps }: { steps: { label: string; state: StepState }[] }) {
  return (
    <div className={s.stepper} aria-label="Progress">
      {steps.map((st, i) => (
        <div key={st.label} style={{ display: "contents" }}>
          <div className={`${s.stepItem} ${st.state === "done" ? s.stepDone : st.state === "now" ? s.stepNow : st.state === "fail" ? s.stepFail : ""}`} aria-current={st.state === "now" ? "step" : undefined}>
            <span className={s.stepDot}>{st.state === "done" ? "✓" : st.state === "fail" ? "!" : i + 1}</span>
            {st.label}
          </div>
          {i < steps.length - 1 && <span className={s.stepBar} />}
        </div>
      ))}
    </div>
  );
}

export function Toolbar({ children }: { children: ReactNode }) {
  return <div className={s.toolbar}>{children}</div>;
}

export function Select<T extends string>(props: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label?: string; ariaLabel?: string }) {
  return (
    <label style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      {props.label && <span className={s.label}>{props.label}</span>}
      <select className={s.select} value={props.value} onChange={(e) => props.onChange(e.target.value as T)} aria-label={props.ariaLabel ?? props.label}>
        {props.options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Switch(props: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; disabled?: boolean; hint?: ReactNode }) {
  return (
    <label style={{ display: "inline-flex", alignItems: "center", gap: 10, fontSize: 13, color: "var(--ink-2)", cursor: props.disabled ? "not-allowed" : "pointer" }}>
      <span className={s.switch}>
        <input type="checkbox" checked={props.checked} disabled={props.disabled} onChange={(e) => props.onChange(e.target.checked)} />
        <span />
      </span>
      <span>
        {props.label}
        {props.hint && <span style={{ display: "block", fontSize: 11.5, color: "var(--ink-3)" }}>{props.hint}</span>}
      </span>
    </label>
  );
}

/** Save JSON the browser already holds (no server round-trip). */
export function downloadJson(filename: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
