import { Link } from "react-router";
import { Server } from "lucide-react";
import { Card, Pill } from "../../../design-system";
import { useServiceRows } from "../../../app/status";
import s from "../dashboard.module.css";

export function ServicesCard() {
  const rows = useServiceRows();
  return (
    <Card title="Active Services" icon={<Server />} actions={<Link className="dim" style={{ fontSize: 12.5 }} to="/admin/health">Manage →</Link>}>
      <ul className={s.svc}>
        {rows.map((r) => (
          <li key={r.id} title={r.endpoint}>
            <span className={`${s.ring} ${r.state === "ok" ? s.ringOk : r.state === "bad" ? s.ringBad : ""}`} />
            <span className={s.svcName}>
              {r.name}
              <small>{r.detail}</small>
            </span>
            <Pill tone={r.state === "ok" ? "ok" : r.state === "bad" ? "bad" : "slate"}>
              {r.state === "ok" ? "Running" : r.state === "bad" ? "Down" : r.state === "absent" ? "Not connected" : "Checking"}
            </Pill>
          </li>
        ))}
      </ul>
    </Card>
  );
}
