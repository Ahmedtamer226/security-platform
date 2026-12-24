import { useMemo, useState } from "react";
import { Grid3x3 } from "lucide-react";
import type { Alert } from "../../../api/blue";
import { useBlueAlerts } from "../../../api/hooks";
import { Card, EmptyState, ErrorState, Legend, Loading, PageHeader, Pill, Tag } from "../../../design-system";
import { SEV_COLOR } from "../../../shared/derive";
import { TECHNIQUES } from "../../../shared/mitre";
import { AlertDrawer } from "../AlertDrawer";
import { mitreGrid } from "../derive";
import { BlueGate } from "../shared";
import s from "../blue.module.css";

export default function MitrePage() {
  return (
    <>
      <PageHeader title="MITRE ATT&CK" subtitle="Techniques behind current alerts, placed under their tactics. Colour is the highest severity seen." srs={["M06-04"]} />
      <BlueGate>
        <Mitre />
      </BlueGate>
    </>
  );
}

function Mitre() {
  const q = useBlueAlerts();
  const [open, setOpen] = useState<Alert | null>(null);
  const grid = useMemo(() => mitreGrid(q.data ?? []), [q.data]);
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  const detected = new Set((q.data ?? []).flatMap((a) => a.mitre_ids));
  const reference = Object.values(TECHNIQUES);

  return (
    <div className={s.stack}>
      <Card title="Observed techniques" icon={<Grid3x3 />} subtitle={`${grid.techniques} techniques · ${q.data!.length} alerts`} actions={<Legend items={(["critical", "high", "medium", "low"] as const).map((k) => ({ label: k, color: SEV_COLOR[k] }))} />}>
        {grid.columns.length === 0 && grid.unmapped.length === 0 ? (
          <EmptyState title="No technique observed yet" compact />
        ) : (
          <div className={s.matrix}>
            {grid.columns.map((col) => (
              <div key={col.tactic} className={s.tacticCol}>
                <div className={s.tacticHead}>{col.tactic}</div>
                {col.cells.map((c) => (
                  <button key={c.id} className={s.techCell} style={{ "--cellc": SEV_COLOR[c.maxSeverity] } as React.CSSProperties} onClick={() => setOpen(c.alerts[0]!)} title={c.alerts.map((a) => a.name).join("\n")}>
                    <b>{c.name}</b>
                    <span className="mono">{c.id}</span> <span>· {c.alerts.length} alert{c.alerts.length > 1 ? "s" : ""}</span>
                  </button>
                ))}
              </div>
            ))}
            {grid.unmapped.length > 0 && (
              <div className={s.tacticCol}>
                <div className={s.tacticHead}>Not in reference</div>
                {grid.unmapped.map((c) => (
                  <button key={c.id} className={s.techCell} style={{ "--cellc": SEV_COLOR[c.maxSeverity] } as React.CSSProperties} onClick={() => setOpen(c.alerts[0]!)}>
                    <b className="mono">{c.id}</b><span>{c.alerts.length} alert(s)</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </Card>
      <Card title="Detection coverage" subtitle="techniques in Blue's ATT&CK knowledge base">
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {reference.map((t) => (
            <span key={t.id} title={`${t.name} · ${t.tactics.join(", ")}`}>
              {detected.has(t.id) ? <Pill tone="ok">{t.id} seen</Pill> : <Tag mono>{t.id}</Tag>}
            </span>
          ))}
        </div>
        <p className={s.note} style={{ marginTop: 10 }}>
          Green techniques appear in current alerts; grey ones are known to Blue but not observed in this data. Click a cell above to open its highest-priority alert.
        </p>
      </Card>
      {open && <AlertDrawer alert={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
