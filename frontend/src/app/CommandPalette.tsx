import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router";
import s from "./shell.module.css";
import { ALL_PAGES } from "./nav";
import { useBlueAlerts, useBlueIncidents, useRedRuns } from "../api/hooks";

type Item = { kind: string; label: string; sub?: string; to: string; text: string };

export function CommandPalette({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const runs = useRedRuns();
  const alerts = useBlueAlerts();
  const incidents = useBlueIncidents();

  useEffect(() => {
    input.current?.focus();
  }, []);

  const items = useMemo<Item[]>(() => {
    const out: Item[] = ALL_PAGES.map((p) => ({ kind: "Page", label: p.title, sub: p.srs.join(" "), to: p.path, text: `${p.title} ${p.purpose} ${p.srs.join(" ")}` }));
    for (const r of runs.data ?? []) out.push({ kind: "Run", label: r.run_id, sub: r.status, to: `/red/campaigns?run=${r.run_id}`, text: `${r.run_id} ${r.status}` });
    for (const a of alerts.data ?? [])
      out.push({ kind: "Alert", label: a.name, sub: a.asset?.hostname ?? a.host_id ?? undefined, to: `/blue/alerts?id=${a.alert_id}`, text: `${a.name} ${a.asset?.hostname ?? ""} ${a.mitre_ids.join(" ")} ${a.severity}` });
    for (const i of incidents.data ?? [])
      out.push({ kind: "Incident", label: i.alerts[0]?.name ?? i.incident_id, sub: i.status.replace(/_/g, " "), to: `/blue/incidents?id=${i.incident_id}`, text: `${i.alerts[0]?.name ?? ""} ${i.asset?.hostname ?? ""} ${i.status}` });
    return out;
  }, [runs.data, alerts.data, incidents.data]);

  const term = q.trim().toLowerCase();
  const hits = (term ? items.filter((i) => i.text.toLowerCase().includes(term)) : items.filter((i) => i.kind === "Page")).slice(0, 14);

  const go = (i: Item | undefined) => {
    if (!i) return;
    nav(i.to);
    onClose();
  };

  return (
    <div className={s.paletteOverlay} onClick={onClose}>
      <div className={s.palette} role="dialog" aria-modal="true" aria-label="Search" onClick={(e) => e.stopPropagation()}>
        <input
          ref={input}
          value={q}
          placeholder="Search pages, SRS IDs, runs, alerts, incidents…"
          onChange={(e) => {
            setQ(e.target.value);
            setSel(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") onClose();
            if (e.key === "ArrowDown") { e.preventDefault(); setSel((x) => Math.min(x + 1, hits.length - 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setSel((x) => Math.max(x - 1, 0)); }
            if (e.key === "Enter") go(hits[sel]);
          }}
          aria-label="Search"
        />
        <div className={s.paletteList} role="listbox">
          {hits.length === 0 && <div className={s.paletteEmpty}>No match in the loaded data.</div>}
          {hits.map((h, i) => (
            <div
              key={`${h.kind}-${h.to}-${i}`}
              role="option"
              aria-selected={i === sel}
              className={`${s.paletteItem} ${i === sel ? s.sel : ""}`}
              onMouseEnter={() => setSel(i)}
              onClick={() => go(h)}
            >
              <span className={s.paletteKind}>{h.kind}</span>
              <span>{h.label}</span>
              {h.sub && <span className={s.paletteSub}>{h.sub}</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
