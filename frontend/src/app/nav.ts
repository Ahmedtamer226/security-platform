import type { PortId } from "../api/ports/registry";

/**
 * The single navigation model: sidebar, routes, command palette and the SRS coverage report all
 * read it. Every mandatory feature M01-01..M12-04 appears on at least one page here
 * (tests/nav.test.ts enforces that).
 */

export type WorkspaceId = "dashboard" | "red" | "blue" | "grc" | "admin";
export type Role = "all" | "red-operator" | "soc-analyst" | "ciso" | "admin";

export type PageDef = {
  path: string; // absolute route
  title: string;
  icon: string; // lucide icon name, resolved in Sidebar
  srs: string[];
  purpose: string;
  /** Endpoints or ports the page reads; shown on planned pages and in the integration matrix. */
  sources: string[];
  ports?: PortId[];
  /** Increment that delivers the page (5.1 = built now). */
  increment: "5.1" | "5.2" | "5.3" | "5.4" | "5.5";
};

export type WorkspaceDef = {
  id: WorkspaceId;
  label: string;
  short: string;
  roles: Role[];
  pages: PageDef[];
};

export const ROLES: { id: Role; label: string }[] = [
  { id: "all", label: "All workspaces" },
  { id: "red-operator", label: "Red Operator" },
  { id: "soc-analyst", label: "SOC Analyst" },
  { id: "ciso", label: "CISO / Risk Owner" },
  { id: "admin", label: "Administrator" },
];

const R = "/api/v1/red";
const B = "/api/v1/blue";

export const WORKSPACES: WorkspaceDef[] = [
  {
    id: "dashboard",
    label: "Overview",
    short: "Overview",
    roles: ["all", "red-operator", "soc-analyst", "ciso", "admin"],
    pages: [
      {
        path: "/", title: "Dashboard", icon: "LayoutDashboard", increment: "5.1",
        srs: ["M01-03", "M01-06"], purpose: "Unified overview of Red, Blue, GRC and platform health",
        sources: [`${R}/runs`, `${R}/runs/{id}`, `${R}/runs/{id}/findings`, `${R}/services`, `${B}/alerts`, `${B}/incidents`, "EX-01", "GET /health"],
        ports: ["grc.posture"],
      },
    ],
  },
  {
    id: "red",
    label: "Red Team",
    short: "Red",
    roles: ["all", "red-operator"],
    pages: [
      { path: "/red/targets", title: "Target Prioritization", icon: "Crosshair", increment: "5.2", srs: ["M02-01", "M01-02"], purpose: "Assets ranked by criticality tier and regulatory exposure", sources: [`${R}/runs/{id}/recon`, "API-01"] },
      { path: "/red/recon", title: "Recon & Attack Surface", icon: "Radar", increment: "5.2", srs: ["M02-01"], purpose: "Attack Surface Map: endpoints, forms, cookies, session, provenance", sources: [`${R}/runs/{id}/recon`] },
      { path: "/red/scope", title: "Scope & Sandbox", icon: "ShieldCheck", increment: "5.2", srs: ["M04-01", "M04-02"], purpose: "Transport allowlist and verifier/OOB/lab health", sources: [`${R}/scope`, `${R}/services`] },
      { path: "/red/campaigns", title: "Campaigns", icon: "Zap", increment: "5.2", srs: ["M03-04", "M01-03"], purpose: "Launch live-lab campaigns, follow the log, browse history", sources: [`POST ${R}/runs`, `${R}/runs`, `${R}/runs/{id}`] },
      { path: "/red/domains", title: "Attack Domains", icon: "Layers", increment: "5.2", srs: ["M02-02", "M02-03", "M02-04", "M02-05"], purpose: "Web & session, business logic, LLM/ML endpoints, mobile & API", sources: [`${R}/runs/{id} (audit engine.run)`] },
      { path: "/red/chains", title: "Chains & Memory", icon: "Workflow", increment: "5.2", srs: ["M03-01", "M03-02", "M03-03"], purpose: "Attack-chain steps, session memory and context inspection", sources: [`${R}/runs/{id}/findings (chain_steps)`] },
      { path: "/red/verification", title: "Verification Gate", icon: "BadgeCheck", increment: "5.2", srs: ["M04-03", "M04-02"], purpose: "Verified vs discarded hypotheses vs weaknesses", sources: [`${R}/runs/{id}`] },
      { path: "/red/findings", title: "Findings & Evidence", icon: "FileWarning", increment: "5.2", srs: ["M04-04", "M01-04"], purpose: "Verified findings, replayable PoC, JSON and SARIF 2.1.0 export", sources: [`${R}/runs/{id}/findings`] },
    ],
  },
  {
    id: "blue",
    label: "Blue Team",
    short: "Blue",
    roles: ["all", "soc-analyst"],
    pages: [
      { path: "/blue/telemetry", title: "Telemetry Sources", icon: "Cable", increment: "5.3", srs: ["M05-01", "M05-02", "M05-03"], purpose: "Perimeter, Windows/AD and Linux collectors; ingestion", sources: [`POST ${B}/ingest`] },
      { path: "/blue/events", title: "Normalized Events", icon: "Rows3", increment: "5.3", srs: ["M05-04"], purpose: "Events in the unified schema", sources: ["(no endpoint yet)"] },
      { path: "/blue/alerts", title: "Alert Triage (XAI)", icon: "Siren", increment: "5.3", srs: ["M06-01", "M06-02", "M06-03", "M06-04"], purpose: "Rule + ML alerts with SHAP, evidence and RAG brief", sources: [`${B}/alerts`] },
      { path: "/blue/mitre", title: "MITRE ATT&CK", icon: "Grid3x3", increment: "5.3", srs: ["M06-04"], purpose: "Technique coverage heatmap", sources: [`${B}/alerts`] },
      { path: "/blue/evaluation", title: "Model Evaluation", icon: "ChartNoAxesCombined", increment: "5.3", srs: ["M06-05"], purpose: "Confusion matrices and threshold trade-off", sources: [`${B}/metrics`] },
      { path: "/blue/incidents", title: "Incidents & SOAR", icon: "Siren", increment: "5.3", srs: ["M07-01", "M07-02"], purpose: "Approve, reject, roll back and resolve containment", sources: [`${B}/incidents`, `POST ${B}/incidents/{id}/…`] },
      { path: "/blue/containment", title: "Containment & Safety", icon: "ShieldAlert", increment: "5.3", srs: ["M07-03"], purpose: "Active rules, gates and self-DoS protection", sources: [`${B}/containment`, `${B}/incidents`] },
      { path: "/blue/validation", title: "Patch Validation & KPIs", icon: "Timer", increment: "5.3", srs: ["M07-04"], purpose: "Virtual-patch retests and MTTD/MTTC/MTTR", sources: [`${B}/incidents`, `POST ${B}/incidents/{id}/retest`] },
    ],
  },
  {
    id: "grc",
    label: "GRC Hub",
    short: "GRC",
    roles: ["all", "ciso"],
    pages: [
      { path: "/grc/posture", title: "Executive Posture", icon: "Gauge", increment: "5.4", srs: ["M10-03", "M10-04"], purpose: "Inherent vs residual risk", sources: [], ports: ["grc.posture"] },
      { path: "/grc/regulations", title: "Regulatory Library", icon: "Library", increment: "5.4", srs: ["M08-01", "M08-02"], purpose: "Frameworks, controls and PDF ingestion with citations", sources: [], ports: ["grc.regulations", "grc.regulations.upload"] },
      { path: "/grc/policies", title: "Policy Hierarchy", icon: "Network", increment: "5.4", srs: ["M08-03"], purpose: "Policy → Standard → SOP", sources: [], ports: ["grc.policies"] },
      { path: "/grc/mapping", title: "Control Mapping", icon: "GitCompareArrows", increment: "5.4", srs: ["M09-01", "M09-02"], purpose: "Many-to-many mapping with rationale", sources: [], ports: ["grc.mapping"] },
      { path: "/grc/gaps", title: "Gaps & Traceability", icon: "Route", increment: "5.4", srs: ["M09-03", "M09-04"], purpose: "Gaps, drift and the end-to-end trace graph", sources: ["API-03R"], ports: ["grc.gaps", "grc.traceability"] },
      { path: "/grc/risks", title: "Risk Register", icon: "TriangleAlert", increment: "5.4", srs: ["M10-01", "M10-02"], purpose: "ISRM methodology, STRIDE and SPOF", sources: [], ports: ["grc.risks", "grc.threat-model"] },
      { path: "/grc/treatment", title: "Treatment & Optimizer", icon: "Scale", increment: "5.4", srs: ["M11-01", "M11-02"], purpose: "Four strategies and budget-constrained optimizer", sources: [], ports: ["grc.treatment", "grc.optimizer"] },
      { path: "/grc/approvals", title: "CISO Approvals", icon: "Stamp", increment: "5.4", srs: ["M11-03"], purpose: "PENDING_CISO_APPROVAL sign-off", sources: [], ports: ["grc.approvals"] },
      { path: "/grc/continuity", title: "BIA & Continuity", icon: "LifeBuoy", increment: "5.4", srs: ["M12-01", "M12-02"], purpose: "BIA validator, site recommender, SLA auditor", sources: [], ports: ["grc.bia", "grc.continuity"] },
      { path: "/grc/breach", title: "Breach Clocks", icon: "AlarmClock", increment: "5.4", srs: ["M12-03"], purpose: "CSIRT matrix and GDPR/PDPL countdowns", sources: [], ports: ["grc.breach"] },
      { path: "/grc/aar", title: "After-Action Reviews", icon: "ClipboardCheck", increment: "5.4", srs: ["M12-04"], purpose: "Automated AARs from incident timelines", sources: [`${B}/incidents (kpis)`], ports: ["grc.aar"] },
      { path: "/grc/exercises", title: "Exercises & Intake", icon: "Flag", increment: "5.4", srs: ["M01-03", "M01-04", "M01-05"], purpose: "Exercise lifecycle, received findings and incidents", sources: ["EX-01", "API-03R"] },
    ],
  },
  {
    id: "admin",
    label: "Administration",
    short: "Admin",
    roles: ["all", "admin"],
    pages: [
      { path: "/admin/assets", title: "Asset Registry", icon: "Boxes", increment: "5.5", srs: ["M01-01", "M01-02"], purpose: "Synthetic enterprise assets (API-01)", sources: ["API-01"] },
      { path: "/admin/workspaces", title: "Workspaces & Roles", icon: "Users", increment: "5.5", srs: ["M01-06"], purpose: "Role workspaces and their audited actions", sources: [] },
      { path: "/admin/ai-governance", title: "AI Model Governance", icon: "BrainCircuit", increment: "5.5", srs: ["M08-04"], purpose: "Live model inventory and ISO 42001 / PDPL registry", sources: [`${R}/services`, `${B}/metrics`], ports: ["grc.ai-governance"] },
      { path: "/admin/llm", title: "LLM Routing & Usage", icon: "Cpu", increment: "5.5", srs: ["E05-01", "E06-01"], purpose: "Ollama health, routing, fallback and usage (stretch scope)", sources: [`${R}/services`] },
      { path: "/admin/health", title: "System Health", icon: "Activity", increment: "5.5", srs: ["M01-02"], purpose: "Every service health check", sources: ["GET /health", `${R}/services`] },
      { path: "/admin/audit", title: "Audit Log", icon: "ScrollText", increment: "5.5", srs: ["M01-06"], purpose: "Red operator audit + Blue incident history", sources: [`${R}/runs/{id}`, `${B}/incidents`] },
      { path: "/admin/settings", title: "Settings", icon: "Settings", increment: "5.5", srs: [], purpose: "Service URLs, mode, analyst identity (this browser only)", sources: [] },
    ],
  },
];

export const ALL_PAGES = WORKSPACES.flatMap((w) => w.pages.map((p) => ({ ...p, workspace: w.id })));

export function workspaceOf(pathname: string): WorkspaceId {
  const seg = pathname.split("/")[1] ?? "";
  return (["red", "blue", "grc", "admin"] as const).includes(seg as never) ? (seg as WorkspaceId) : "dashboard";
}

/** Which workspaces a signed-in GRC role works in (SRS M01-06). The services enforce it too. */
const ROLE_WORKSPACES: Record<string, readonly WorkspaceId[]> = {
  red_operator: ["dashboard", "red"],
  soc_analyst: ["dashboard", "blue"],
  ciso: ["dashboard", "blue", "grc"],
  admin: ["dashboard", "red", "blue", "grc", "admin"],
};
export const mayOpenWorkspace = (authRole: string | null | undefined, id: WorkspaceId): boolean =>
  id === "dashboard" || !!ROLE_WORKSPACES[authRole ?? ""]?.includes(id);

