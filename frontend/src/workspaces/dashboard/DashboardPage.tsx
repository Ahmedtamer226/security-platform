import { useEffect, useState } from "react";
import { CalendarDays, Clock } from "lucide-react";
import { PageHeader } from "../../design-system";
import { useConfig } from "../../config/ConfigContext";
import { useDashboardData } from "./useDashboardData";
import { KpiRow } from "./widgets/KpiRow";
import { DetectionTimeline } from "./widgets/DetectionTimeline";
import { SeverityDonut } from "./widgets/SeverityDonut";
import { TopAttacks } from "./widgets/TopAttacks";
import { ContainmentKpis } from "./widgets/ContainmentKpis";
import { RiskPosture } from "./widgets/RiskPosture";
import { ExerciseCard } from "./widgets/ExerciseCard";
import { RecentActivity } from "./widgets/RecentActivity";
import { ServicesCard } from "./widgets/ServicesCard";
import { QuickActions } from "./widgets/QuickActions";
import s from "./dashboard.module.css";

function UtcClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);
  return (
    <div className={s.clock} aria-label="Current time, UTC">
      <span><CalendarDays /><b>{now.toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric", timeZone: "UTC" })}</b></span>
      <span><Clock /><b className="tabular">{now.toISOString().slice(11, 19)} UTC</b></span>
    </div>
  );
}

export default function DashboardPage() {
  const c = useConfig();
  const d = useDashboardData();
  return (
    <>
      <PageHeader
        title={`Welcome, ${c.userName}`}
        subtitle={`Unified security operations across Red, Blue and GRC · ${c.mode} mode · every figure below comes from a live service`}
        actions={<UtcClock />}
      />
      <KpiRow d={d} />
      <div className={`${s.grid} ${s.charts}`}>
        <DetectionTimeline d={d} />
        <SeverityDonut d={d} />
        <TopAttacks d={d} />
      </div>
      <div className={`${s.grid} ${s.three}`}>
        <ContainmentKpis d={d} />
        <RiskPosture />
        <ExerciseCard d={d} />
      </div>
      <div className={`${s.grid} ${s.three}`}>
        <RecentActivity d={d} />
        <ServicesCard />
        <QuickActions d={d} />
      </div>
    </>
  );
}
