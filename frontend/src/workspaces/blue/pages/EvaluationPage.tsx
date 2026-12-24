import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { ChartNoAxesCombined } from "lucide-react";
import type { Matrix } from "../../../api/blue";
import { useBlueMetrics } from "../../../api/hooks";
import { Card, Chart, DataTable, EmptyState, ErrorState, Loading, PageHeader, Select, Stat, Stats } from "../../../design-system";
import { BlueGate, pct } from "../shared";
import s from "../blue.module.css";

type Det = "hybrid" | "ml" | "rules";
const DET_LABEL: Record<Det, string> = { hybrid: "Hybrid (rule OR ML)", ml: "ML (random forest)", rules: "Rules only" };

export default function EvaluationPage() {
  return (
    <>
      <PageHeader title="Model Evaluation" subtitle="Held-out test results from Blue's evaluation report: confusion matrices, threshold trade-off and recall per attack." srs={["M06-05"]} />
      <BlueGate>
        <Evaluation />
      </BlueGate>
    </>
  );
}

function ConfusionMatrix({ m }: { m: Matrix }) {
  return (
    <div className={s.cm} role="table" aria-label="Confusion matrix">
      <div />
      <div className={s.cmHead}>predicted attack</div>
      <div className={s.cmHead}>predicted benign</div>
      <div className={s.cmHead} style={{ textAlign: "right" }}>actual attack</div>
      <div className={s.cmGood}><b>{m.TP}</b>TP</div>
      <div className={s.cmBad}><b>{m.FN}</b>FN (missed)</div>
      <div className={s.cmHead} style={{ textAlign: "right" }}>actual benign</div>
      <div className={s.cmBad}><b>{m.FP}</b>FP (noise)</div>
      <div className={s.cmGood}><b>{m.TN}</b>TN</div>
    </div>
  );
}

type AttackRow = { attack: string; windows: number; recall_rules: number; recall_ml: number; recall_hybrid: number };

function Evaluation() {
  const q = useBlueMetrics();
  const [det, setDet] = useState<Det>("hybrid");
  const attacks = useMemo<AttackRow[]>(() => Object.entries(q.data?.per_attack ?? {}).map(([attack, v]) => ({ attack, ...v })), [q.data]);
  const columns = useMemo<ColumnDef<AttackRow, any>[]>(
    () => [
      { header: "Attack / variant", accessorKey: "attack", cell: (c) => <span className="mono">{c.getValue()}</span> },
      { header: "Windows", accessorKey: "windows", meta: { numeric: true } },
      { header: "Recall · rules", accessorKey: "recall_rules", meta: { numeric: true }, cell: (c) => pct(c.getValue(), 0) },
      { header: "Recall · ML", accessorKey: "recall_ml", meta: { numeric: true }, cell: (c) => pct(c.getValue(), 0) },
      { header: "Recall · hybrid", accessorKey: "recall_hybrid", meta: { numeric: true }, cell: (c) => <b>{pct(c.getValue(), 0)}</b> },
    ],
    [],
  );
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} />;
  if (!q.data) return <EmptyState title="No evaluation report yet">Blue serves <code>reports/confusion_matrix.json</code> once its evaluation has been run (<code>python -m blue_team evaluate</code>).</EmptyState>;
  const m = q.data;
  const cur = m[det];
  const sweep = m.threshold_sweep;

  return (
    <div className={s.stack}>
      <Card title={`${m.model ?? "model"} · threshold ${m.threshold ?? "—"}`} icon={<ChartNoAxesCombined />} subtitle={`${m.test_windows ?? "?"} test windows · ${m.malicious_windows ?? "?"} malicious · ${m.benign_windows ?? "?"} benign`}>
        <Stats>
          {(["rules", "ml", "hybrid"] as const).map((k) => (
            <Stat key={k} label={DET_LABEL[k]} value={`F1 ${m[k].f1.toFixed(3)}`} hint={`precision ${pct(m[k].precision)} · recall ${pct(m[k].recall)} · FPR ${pct(m[k].false_positive_rate, 2)}`} />
          ))}
        </Stats>
      </Card>
      <div className={s.grid2}>
        <Card title="Confusion matrix" actions={<Select ariaLabel="Detector" value={det} onChange={setDet} options={(Object.keys(DET_LABEL) as Det[]).map((k) => ({ value: k, label: DET_LABEL[k] }))} />}>
          <ConfusionMatrix m={cur} />
          <p className={s.note} style={{ marginTop: 10 }}>Accuracy {pct(cur.accuracy, 2)} · precision {pct(cur.precision, 2)} · recall {pct(cur.recall, 2)} · F1 {cur.f1.toFixed(4)}</p>
        </Card>
        <Card title="Threshold trade-off" subtitle="ML and hybrid, from the evaluation sweep">
          {sweep.length === 0 ? <p className={s.note}>The report has no threshold sweep.</p> : (
            <Chart
              height={260}
              ariaLabel="Precision, recall and false-positive rate by threshold"
              option={{
                tooltip: { trigger: "axis", valueFormatter: (v: unknown) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : String(v)) },
                legend: { top: 0 },
                grid: { left: 40, right: 14, top: 34, bottom: 28 },
                xAxis: { type: "category", name: "threshold", nameLocation: "middle", nameGap: 22, data: sweep.map((p) => p.threshold.toFixed(2)) },
                yAxis: { type: "value", min: 0, max: 1, axisLabel: { formatter: (v: number) => `${v * 100}%` } },
                series: [
                  { name: "precision (ML)", type: "line", data: sweep.map((p) => p.ml.precision), itemStyle: { color: "#22c55e" } },
                  { name: "recall (ML)", type: "line", data: sweep.map((p) => p.ml.recall), itemStyle: { color: "#3b82f6" } },
                  { name: "FPR (ML)", type: "line", data: sweep.map((p) => p.ml.false_positive_rate ?? null), itemStyle: { color: "#ef4444" } },
                  { name: "F1 (hybrid)", type: "line", lineStyle: { type: "dashed" }, data: sweep.map((p) => p.hybrid.f1), itemStyle: { color: "#a855f7" },
                    markLine: m.threshold != null ? { symbol: "none", silent: true, lineStyle: { color: "#94a3b8", type: "dotted" }, label: { formatter: "in use" }, data: [{ xAxis: m.threshold.toFixed(2) }] } : undefined },
                ],
              }}
            />
          )}
        </Card>
      </div>
      <div className={s.grid2}>
        <Card title="Recall per attack" flush>
          <DataTable data={attacks} columns={columns} empty={<EmptyState title="No per-attack breakdown" compact />} />
        </Card>
        <Card title="Hybrid by log source">
          {Object.keys(m.per_os_hybrid).length === 0 ? <p className={s.note}>No per-source breakdown.</p> : (
            <Chart
              height={240}
              ariaLabel="Hybrid precision and recall per log source"
              option={{
                tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, valueFormatter: (v: unknown) => (typeof v === "number" ? `${(v * 100).toFixed(1)}%` : String(v)) },
                legend: { top: 0 },
                grid: { left: 40, right: 10, top: 34, bottom: 24 },
                xAxis: { type: "category", data: Object.keys(m.per_os_hybrid) },
                yAxis: { type: "value", min: 0, max: 1, axisLabel: { formatter: (v: number) => `${v * 100}%` } },
                series: (["precision", "recall", "f1"] as const).map((k, i) => ({
                  name: k, type: "bar", barMaxWidth: 22, itemStyle: { color: ["#22c55e", "#3b82f6", "#a855f7"][i], borderRadius: [3, 3, 0, 0] },
                  data: Object.values(m.per_os_hybrid).map((v) => v[k]),
                })),
              }}
            />
          )}
        </Card>
      </div>
    </div>
  );
}
