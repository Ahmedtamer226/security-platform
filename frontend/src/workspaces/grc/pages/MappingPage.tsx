import { GitCompareArrows } from "lucide-react";
import { MAPPING_RELATIONS } from "../../../api/ports/contracts";
import { Card, PageHeader, Pill, type Tone } from "../../../design-system";
import { GrcBanner, PortCard } from "../shared";
import s from "../grc.module.css";

const REL: Record<(typeof MAPPING_RELATIONS)[number], { tone: Tone; text: string }> = {
  Equivalent: { tone: "ok", text: "Both requirements demand the same outcome; satisfying one satisfies the other." },
  Overlapping: { tone: "info", text: "Large common core, each adds detail the other lacks." },
  "Partially Overlapping": { tone: "warn", text: "Only part of the requirement is shared: the rest must be met separately." },
  "Framework-Specific": { tone: "slate", text: "No counterpart in the other framework." },
};

export default function MappingPage() {
  return (
    <>
      <PageHeader title="Control Mapping" subtitle="Many-to-many mapping between frameworks, each with a legal/technical rationale and the clauses that justify it." srs={["M09-01", "M09-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Card title="Relationship types (M09-01)" icon={<GitCompareArrows />}>
          <div className={s.grid4}>
            {MAPPING_RELATIONS.map((r) => (
              <div key={r} className={s.tile}><h4><Pill tone={REL[r].tone}>{r}</Pill></h4><p className={s.note}>{REL[r].text}</p></div>
            ))}
          </div>
          <p className={s.note} style={{ marginTop: 12 }}>
            Mappings may be 1-to-many or many-to-1. A mapping is only accepted with a substantive rationale and clause evidence (M09-02): the UI rejects
            any mapping that arrives without clause evidence, so similarity scores alone can never appear as a mapping here.
          </p>
        </Card>
        <PortCard port="grc.mapping" title="Mappings" columns={["Source control", "Target control(s)", "Relation", "Rationale", "Clause evidence"]} what="Each row opens the full rationale with the cited clauses from both frameworks side by side." />
        <PortCard port="grc.mapping" title="Coverage matrix" what="Framework × framework heatmap of how many controls are equivalent, overlapping, partial or framework-specific." />
      </div>
    </>
  );
}
