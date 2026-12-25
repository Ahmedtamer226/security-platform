import { GitCompareArrows } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { MAPPING_RELATIONS } from "../../../api/ports/contracts";
import type { MappingRow } from "../../../api/grc-read";
import { Card, PageHeader, Pill, type Tone } from "../../../design-system";
import { GrcBanner, PortCard } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import s from "../grc.module.css";

const clause = (x: { framework_id: string; clause_id?: string | null }) => `${x.framework_id}${x.clause_id ? " " + x.clause_id : ""}`;
const MAPPING_COLS: ColumnDef<MappingRow, any>[] = [
  { header: "Source control", id: "source", accessorFn: (m) => clause(m.source) },
  { header: "Target control", id: "target", accessorFn: (m) => clause(m.target) },
  { header: "Classification", accessorKey: "classification" },
  { header: "Review", accessorKey: "review_status" },
  { header: "Reviewer", id: "reviewer", accessorFn: (m) => m.reviewer ?? "—" },
];

const REL: Record<(typeof MAPPING_RELATIONS)[number], { tone: Tone; text: string }> = {
  Equivalent: { tone: "ok", text: "Both requirements demand the same outcome; satisfying one satisfies the other." },
  Overlapping: { tone: "info", text: "Large common core, each adds detail the other lacks." },
  "Partially Overlapping": { tone: "warn", text: "Only part of the requirement is shared: the rest must be met separately." },
  "Framework-Specific": { tone: "slate", text: "No counterpart in the other framework." },
};

export default function MappingPage() {
  const mappings = useGrcRead<MappingRow[]>("grc.mapping", "list", (a) => a.mappings());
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
        <LivePortTable port="grc.mapping" title="Mappings" query={mappings} columns={MAPPING_COLS} columnsHint={["Source control", "Target control(s)", "Relation", "Rationale", "Clause evidence"]} emptyTitle="No control mappings recorded yet." what="Each row opens the full rationale with the cited clauses from both frameworks side by side." />
        <PortCard port="grc.mapping" title="Coverage matrix" what="Framework × framework heatmap of how many controls are equivalent, overlapping, partial or framework-specific." />
      </div>
    </>
  );
}
