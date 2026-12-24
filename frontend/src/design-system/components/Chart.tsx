import { useEffect, useMemo, useRef } from "react";
import type { EChartsCoreOption } from "echarts/core";
import { echarts } from "./echarts";

/** ECharts wrapper: themed, resizes with its box, disposes on unmount. */
export function Chart({ option, height = 240, ariaLabel }: { option: EChartsCoreOption; height?: number | string; ariaLabel?: string }) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<ReturnType<typeof echarts.init> | null>(null);

  useEffect(() => {
    if (!el.current) return;
    const c = echarts.init(el.current, "secplat", { renderer: "canvas" });
    chart.current = c;
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(el.current);
    return () => {
      ro.disconnect();
      c.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    chart.current?.setOption(option, { notMerge: true });
  }, [option]);

  return <div ref={el} style={{ width: "100%", height }} role="img" aria-label={ariaLabel} />;
}

export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const key = values.join(",");
  const option = useMemo(
    () => ({
        animation: false,
        grid: { left: 0, right: 4, top: 6, bottom: 2 },
        xAxis: { type: "category", show: false, boundaryGap: false, data: values.map((_, i) => i) },
        yAxis: { type: "value", show: false, min: 0 },
        series: [{
          type: "line", data: values, smooth: 0.35, symbol: "none", lineStyle: { color, width: 2.2 },
          areaStyle: { color: { type: "linear", x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: `${color}66` }, { offset: 1, color: `${color}00` }] } },
        }],
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `key` is the value identity of `values`
    [key, color],
  );
  return <Chart height="100%" option={option} />;
}
