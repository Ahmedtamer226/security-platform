import type { ReactNode } from "react";
import s from "./ds.module.css";

export function Card(props: {
  title?: ReactNode;
  icon?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  flush?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  const { title, icon, subtitle, actions, flush, className, children } = props;
  return (
    <section className={[s.card, flush ? s.cardFlush : "", className ?? ""].join(" ")}>
      {(title || actions) && (
        <header className={s.cardHead}>
          {title && (
            <h3 className={s.cardTitle}>
              {icon}
              {title}
            </h3>
          )}
          {subtitle && <span className={s.cardSub}>{subtitle}</span>}
          <span className={s.spacer} />
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}
