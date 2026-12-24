import { useMemo, useState } from "react";
import { Link } from "react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { Download, ScrollText } from "lucide-react";
import { useBlueIncidents } from "../../../api/hooks";
import { Button, Card, DataTable, EmptyState, Loading, PageHeader, Pill, Select, Toolbar, downloadJson } from "../../../design-system";
import { activityFeed, dayTime, type Activity } from "../../../shared/derive";
import { useRedRecords } from "../useAdminData";
import s from "../admin.module.css";

const h = createColumnHelper<Activity>();
const cols = [
  h.accessor("ts", { header: "Time (UTC)", cell: (c) => <span className="mono">{dayTime(c.getValue())}</span> }),
  h.accessor("source", { header: "Source", cell: (c) => <Pill tone={c.getValue() === "red" ? "critical" : "info"}>{c.getValue()}</Pill> }),
  h.accessor("actor", { header: "Actor", cell: (c) => <span className="mono">{c.getValue()}</span> }),
  h.accessor("action", { header: "Action", cell: (c) => <span className="mono">{c.getValue()}</span> }),
  h.accessor("result", { header: "Result", cell: (c) => <Pill tone={c.row.original.tone}>{c.getValue() || "—"}</Pill> }),
  h.accessor("text", { header: "Detail", enableSorting: false }),
];

export default function AuditPage() {
  const red = useRedRecords();
  const incidents = useBlueIncidents();
  const [src, setSrc] = useState<"all" | "red" | "blue">("all");
  const [actor, setActor] = useState("all");
  const feed = useMemo(() => activityFeed(red.records, incidents.data ?? []), [red.records, incidents.data]);
  const actors = useMemo(() => [...new Set(feed.map((a) => a.actor))].sort(), [feed]);
  const rows = feed.filter((a) => (src === "all" || a.source === src) && (actor === "all" || a.actor === actor));
  return (
    <>
      <PageHeader title="Audit Log" subtitle="Red's operator audit and Blue's incident history in one timeline, newest first." srs={["M01-06"]} />
      <div className={s.stack}>
        <Card
          title="Audited actions"
          icon={<ScrollText />}
          subtitle={`${rows.length} of ${feed.length} entries · last ${red.records.length} Red runs, all Blue incidents`}
          actions={<Button icon={<Download size={15} />} disabled={rows.length === 0} onClick={() => downloadJson(`audit-${new Date().toISOString().slice(0, 19)}.json`, rows)}>Export JSON</Button>}
          flush
        >
          <div style={{ padding: "10px 14px 0" }}>
            <Toolbar>
              <Select ariaLabel="Source" value={src} onChange={setSrc} options={[{ value: "all", label: "All sources" }, { value: "red", label: "Red" }, { value: "blue", label: "Blue" }]} />
              <Select ariaLabel="Actor" value={actor} onChange={setActor} options={[{ value: "all", label: "All actors" }, ...actors.map((a) => ({ value: a, label: a }))]} />
            </Toolbar>
          </div>
          {red.pending && incidents.isPending ? <div style={{ padding: 14 }}><Loading compact /></div> : (
            <DataTable data={rows} columns={cols} empty={<EmptyState compact title="No audited action matches" />} />
          )}
        </Card>
        <p className={s.note}>Each entry comes from the service that performed the action; this page only merges them. Open a run in <Link to="/red/campaigns">Campaigns</Link> or an incident in <Link to="/blue/incidents">Incidents</Link> for its full trail.</p>
      </div>
    </>
  );
}
