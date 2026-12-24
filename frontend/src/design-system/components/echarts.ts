// Tree-shaken ECharts build plus the platform's dark theme. Only the parts we use are bundled.
import * as echarts from "echarts/core";
import { BarChart, HeatmapChart, LineChart, PieChart } from "echarts/charts";
import {
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  TooltipComponent,
  VisualMapComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";

echarts.use([
  BarChart, HeatmapChart, LineChart, PieChart,
  DataZoomComponent, GridComponent, LegendComponent, MarkLineComponent, TooltipComponent, VisualMapComponent,
  CanvasRenderer,
]);

const AXIS = { lineStyle: { color: "#1c2945" } };
echarts.registerTheme("secplat", {
  color: ["#3b82f6", "#f0444f", "#a259f7", "#22c55e", "#f5b423", "#f97316", "#22b8cf"],
  backgroundColor: "transparent",
  textStyle: { fontFamily: "Inter Variable, system-ui, sans-serif", color: "#a3afc8" },
  categoryAxis: { axisLine: AXIS, axisTick: { show: false }, axisLabel: { color: "#66748f" }, splitLine: { show: false } },
  valueAxis: { axisLine: { show: false }, axisLabel: { color: "#66748f" }, splitLine: { lineStyle: { color: "#16213a", type: "dashed" } } },
  tooltip: {
    backgroundColor: "#101a30", borderColor: "#24324f", borderWidth: 1, textStyle: { color: "#eef2fb", fontSize: 12 },
    extraCssText: "box-shadow:0 12px 30px rgba(0,0,0,.5);border-radius:10px;",
  },
  legend: { textStyle: { color: "#a3afc8" } },
});

export { echarts };
