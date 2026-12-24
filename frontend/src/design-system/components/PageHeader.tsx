import type { ReactNode } from "react";
import s from "./ds.module.css";

/** Page title, one-line purpose and the SRS feature IDs the page traces to. */
export function PageHeader(props: { title: ReactNode; subtitle?: ReactNode; srs?: string[]; actions?: ReactNode }) {
  return (
    <div className={s.pageHead}>
      <div>
        <h1 className={s.pageTitle}>{props.title}</h1>
        {props.subtitle && <p className={s.pageSub}>{props.subtitle}</p>}
        {props.srs && props.srs.length > 0 && (
          <div className={s.srsTags} aria-label="SRS features">
            {props.srs.map((id) => (
              <span key={id} className={s.srsTag}>
                {id}
              </span>
            ))}
          </div>
        )}
      </div>
      <span className={s.spacer} />
      {props.actions}
    </div>
  );
}
