import { lazy, Suspense } from "react";
import { createBrowserRouter, RouterProvider } from "react-router";
import { AppShell } from "./AppShell";
import { ALL_PAGES } from "./nav";
import { NotFound, PlannedPage, RouteError } from "./PlannedPage";
import { GrcGuard } from "./auth/GrcGuard";
import { WorkspaceGuard } from "./auth/WorkspaceGuard";
import { Loading } from "../design-system";

// Each workspace is its own lazily-loaded chunk.
const DashboardPage = lazy(() => import("../workspaces/dashboard/DashboardPage"));

const red = {
  targets: lazy(() => import("../workspaces/red/pages/TargetsPage")),
  recon: lazy(() => import("../workspaces/red/pages/ReconPage")),
  scope: lazy(() => import("../workspaces/red/pages/ScopePage")),
  campaigns: lazy(() => import("../workspaces/red/pages/CampaignsPage")),
  domains: lazy(() => import("../workspaces/red/pages/DomainsPage")),
  chains: lazy(() => import("../workspaces/red/pages/ChainsPage")),
  verification: lazy(() => import("../workspaces/red/pages/VerificationPage")),
  findings: lazy(() => import("../workspaces/red/pages/FindingsPage")),
};

const blue = {
  telemetry: lazy(() => import("../workspaces/blue/pages/TelemetryPage")),
  events: lazy(() => import("../workspaces/blue/pages/EventsPage")),
  alerts: lazy(() => import("../workspaces/blue/pages/AlertsPage")),
  mitre: lazy(() => import("../workspaces/blue/pages/MitrePage")),
  evaluation: lazy(() => import("../workspaces/blue/pages/EvaluationPage")),
  incidents: lazy(() => import("../workspaces/blue/pages/IncidentsPage")),
  containment: lazy(() => import("../workspaces/blue/pages/ContainmentPage")),
  validation: lazy(() => import("../workspaces/blue/pages/ValidationPage")),
};

const grc = {
  posture: lazy(() => import("../workspaces/grc/pages/PosturePage")),
  regulations: lazy(() => import("../workspaces/grc/pages/RegulationsPage")),
  policies: lazy(() => import("../workspaces/grc/pages/PoliciesPage")),
  mapping: lazy(() => import("../workspaces/grc/pages/MappingPage")),
  gaps: lazy(() => import("../workspaces/grc/pages/GapsPage")),
  risks: lazy(() => import("../workspaces/grc/pages/RisksPage")),
  treatment: lazy(() => import("../workspaces/grc/pages/TreatmentPage")),
  approvals: lazy(() => import("../workspaces/grc/pages/ApprovalsPage")),
  continuity: lazy(() => import("../workspaces/grc/pages/ContinuityPage")),
  breach: lazy(() => import("../workspaces/grc/pages/BreachPage")),
  aar: lazy(() => import("../workspaces/grc/pages/AarPage")),
  exercises: lazy(() => import("../workspaces/grc/pages/ExercisesPage")),
};

const admin = {
  assets: lazy(() => import("../workspaces/admin/pages/AssetsPage")),
  workspaces: lazy(() => import("../workspaces/admin/pages/WorkspacesPage")),
  "ai-governance": lazy(() => import("../workspaces/admin/pages/AiGovernancePage")),
  llm: lazy(() => import("../workspaces/admin/pages/LlmPage")),
  health: lazy(() => import("../workspaces/admin/pages/HealthPage")),
  audit: lazy(() => import("../workspaces/admin/pages/AuditPage")),
  settings: lazy(() => import("../workspaces/admin/pages/SettingsPage")),
};

const BUILT: Record<string, React.ComponentType> = {
  "/": DashboardPage,
  ...Object.fromEntries(Object.entries(red).map(([k, v]) => [`/red/${k}`, v])),
  ...Object.fromEntries(Object.entries(blue).map(([k, v]) => [`/blue/${k}`, v])),
  ...Object.fromEntries(Object.entries(grc).map(([k, v]) => [`/grc/${k}`, v])),
  ...Object.fromEntries(Object.entries(admin).map(([k, v]) => [`/admin/${k}`, v])),
};

const router = createBrowserRouter([
  {
    path: "/",
    element: <AppShell />,
    errorElement: <RouteError />,
    children: [
      ...ALL_PAGES.map((p) => {
        const Page = BUILT[p.path];
        const content = Page ? (
          <Suspense fallback={<Loading />}>
            <Page />
          </Suspense>
        ) : (
          <PlannedPage page={p} />
        );
        return {
          path: p.path === "/" ? undefined : p.path.slice(1),
          index: p.path === "/" ? true : undefined,
          errorElement: <RouteError />,
          // Every /grc/* route is behind the GRC human-session gate (Increment 1); Red, SOC and
          // Admin open only for the roles that work there (M01-06).
          element: p.path.startsWith("/grc/") ? <GrcGuard>{content}</GrcGuard>
            : p.workspace === "dashboard" ? content : <WorkspaceGuard workspace={p.workspace}>{content}</WorkspaceGuard>,
        };
      }),
      { path: "*", element: <NotFound /> },
    ],
  },
]);

export function App() {
  return <RouterProvider router={router} />;
}
