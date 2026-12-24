import { Link } from "react-router";
import { Route } from "lucide-react";
import { Card, EmptyState, Loading, PageHeader, Pill, SeverityPill, Tag } from "../../../design-system";
import { cvssBand } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { evidenceLinks } from "../derive";
import { GrcBanner, PortCard, PortTag } from "../shared";
import s from "../grc.module.css";

export default function GapsPage() {
  const ev = useEvidence();
  const links = evidenceLinks(ev.blue.incidents);
  const node = (title: string, live: boolean, body: React.ReactNode, port?: string) => (
    <div className={`${s.chainNode} ${live ? s.chainLive : s.chainAwait}`}>
      <h5>{title}</h5>
      <div style={{ fontSize: 13 }}>{body}</div>
      {port ? <PortTag port={port} /> : <Pill tone="ok">live</Pill>}
    </div>
  );
  return (
    <>
      <PageHeader title="Gaps & Traceability" subtitle="Where a control meets one framework but misses another, drift flagged by successful Red exploits, and the end-to-end trace graph." srs={["M09-03", "M09-04"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Card title="Traceability chain (M09-04)" icon={<Route />}>
          <div className={s.chain}>
            {node("Regulatory clause", false, "From the regulatory library", "grc.traceability")}
            {node("Organisational control", false, "Mapped control", "grc.traceability")}
            {node("Policy / SOP", false, "Policy hierarchy node", "grc.policies")}
            {node("Red / Blue evidence", true, ev.red.pending || ev.blue.pending ? "…" : <><b>{ev.red.findings.length}</b> verified findings · <b>{links.length}</b> incidents linked to findings</>)}
            {node("Risk register item", false, "Risk it updates", "grc.risks")}
          </div>
        </Card>
        <Card title="Live evidence links" subtitle="incidents Blue tied to Red findings">
          {ev.blue.pending ? <Loading compact /> : links.length === 0 ? (
            <EmptyState compact title="No incident is linked to a Red finding yet" />
          ) : (
            links.map((l) => (
              <div key={l.incident.incident_id} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", padding: "6px 0", borderBottom: "1px dashed var(--line-soft)" }}>
                <Link to={`/blue/incidents?id=${l.incident.incident_id}`}><b>{l.incident.alerts[0]?.name ?? l.incident.incident_id}</b></Link>
                <span className="dim">{l.incident.asset?.hostname}</span>
                <span style={{ flex: 1 }} />
                {l.finding_ids.map((f) => {
                  const fd = ev.red.findings.find((x) => x.finding_id === f);
                  return <span key={f}>{fd ? <SeverityPill severity={cvssBand(fd.cvss_score) === "none" ? "low" : cvssBand(fd.cvss_score)} /> : null}<Tag mono title={fd?.title ?? "not in Red's local export queue"}>{f.slice(0, 8)}…</Tag></span>;
                })}
              </div>
            ))
          )}
          <p className={s.note} style={{ marginTop: 10 }}>Blue reads these finding IDs from GRC's findings for the exercise (API-03R); in standalone mode it reads Red's shared PoC fixtures instead. IDs not in Red's local export queue show without details.</p>
        </Card>
        <PortCard port="grc.gaps" title="Compliance gaps & drift (M09-03)" columns={["Control", "Satisfies", "Misses", "Nuance", "Drift", "Red findings"]} what="Controls that satisfy framework A but miss framework B's nuance, and controls flagged as drifted because a Red exploit succeeded against them." />
      </div>
    </>
  );
}
