import type { ColumnDef } from "@tanstack/react-table";
import type { FrameworkRow } from "../../../api/grc-read";
import { PageHeader } from "../../../design-system";
import { GrcBanner } from "../shared";
import { LivePortTable, useGrcRead } from "../live";
import { Workflows } from "../actions";
import { REGULATION_FLOWS } from "../flows";
import s from "../grc.module.css";

const FRAMEWORK_COLS: ColumnDef<FrameworkRow, any>[] = [
  { header: "Framework", accessorKey: "framework_id" },
  { header: "Name", accessorKey: "name" },
  { header: "Publisher", id: "publisher", accessorFn: (f) => f.publisher ?? "—" },
];

export default function RegulationsPage() {
  const frameworks = useGrcRead<FrameworkRow[]>("grc.regulations", "frameworks", (a) => a.frameworks());
  return (
    <>
      <PageHeader title="Regulatory Library" subtitle="Core control baselines, plus any regulation or circular you upload, parsed into obligations with page/article citations." srs={["M08-01", "M08-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <div className={s.wide}>
          <LivePortTable port="grc.regulations" title="Regulatory frameworks" query={frameworks} columns={FRAMEWORK_COLS} columnsHint={["Framework", "Name", "Publisher"]} emptyTitle="No frameworks available yet." what="The core baselines and any uploaded regulation, each with its publisher and availability." />
          <Workflows title="Ingest and read regulations (M08-02)" flows={REGULATION_FLOWS} />
        </div>
      </div>
    </>
  );
}
