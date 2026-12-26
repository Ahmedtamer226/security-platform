import { Link } from "react-router";
import { Card, EmptyState, Loading, PageHeader, SeverityPill, Tag } from "../../../design-system";
import { cvssBand } from "../../../shared/derive";
import { useEvidence } from "../../../shared/useEvidence";
import { evidenceLinks } from "../derive";
import { GrcBanner } from "../shared";
import { Workflows } from "../actions";
import { GAP_FLOWS } from "../flows";
import s from "../grc.module.css";

export default function GapsPage() {
  const ev = useEvidence();
  const links = evidenceLinks(ev.blue.incidents);
  return (
    <>
      <PageHeader title="Gaps & Traceability" subtitle="Where a control meets one framework but misses another, drift flagged by successful Red exploits, and the end-to-end trace graph." srs={["M09-03", "M09-04"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Workflows title="Gaps, drift and traceability (M09-03, M09-04)" flows={GAP_FLOWS} />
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
      </div>
    </>
  );
}
