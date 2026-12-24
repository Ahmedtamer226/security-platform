import type { PortId } from "./registry";
import type {
  Aar, Approval, BiaEntry, BreachClock, ComplianceGap, ControlMapping, Framework, Obligation, OptimizerResult, PolicyNode, PostureDelta, Risk, ThreatModel, TraceChain, Treatment,
} from "./contracts";
import type { z } from "zod";
import type { CsirtRole, SiteRecommendation, SlaFlag, UploadResult } from "./contracts";

/**
 * Everything the GRC workspace asks of the GRC backend, one method per capability. Pages depend on
 * this interface only. Until GRC publishes openapi.yaml it is bound to `notConnected`, which never
 * sends a request; binding it later means writing one adapter, not touching any page.
 */
export interface GrcPorts {
  posture(): Promise<PostureDelta[]>; // grc.posture
  frameworks(): Promise<Framework[]>; // grc.regulations
  obligations(frameworkId: string): Promise<Obligation[]>; // grc.regulations
  uploadRegulation(file: File): Promise<z.infer<typeof UploadResult>>; // grc.regulations.upload
  policies(): Promise<PolicyNode[]>; // grc.policies
  generatePolicies(controlIds: string[]): Promise<PolicyNode[]>; // grc.policies
  mappings(): Promise<ControlMapping[]>; // grc.mapping
  gaps(): Promise<ComplianceGap[]>; // grc.gaps
  traceability(): Promise<TraceChain[]>; // grc.traceability
  risks(): Promise<Risk[]>; // grc.risks
  setMethodology(id: string, weights: Record<string, number>): Promise<Risk[]>; // grc.risks
  threatModels(): Promise<ThreatModel[]>; // grc.threat-model
  treatments(): Promise<Treatment[]>; // grc.treatment
  saveTreatment(t: Pick<Treatment, "risk_id" | "strategy" | "detail" | "cost">): Promise<Treatment>; // grc.treatment
  optimize(budget: number): Promise<OptimizerResult>; // grc.optimizer
  approvals(): Promise<Approval[]>; // grc.approvals
  signApproval(id: string, decision: "APPROVED" | "REJECTED", rationale: string): Promise<Approval>; // grc.approvals
  bia(): Promise<BiaEntry[]>; // grc.bia
  saveBia(e: BiaEntry): Promise<BiaEntry>; // grc.bia
  siteRecommendations(): Promise<z.infer<typeof SiteRecommendation>[]>; // grc.continuity
  auditSla(file: File): Promise<z.infer<typeof SlaFlag>[]>; // grc.continuity
  breachClocks(): Promise<BreachClock[]>; // grc.breach
  csirtMatrix(): Promise<z.infer<typeof CsirtRole>[]>; // grc.breach
  aars(): Promise<Aar[]>; // grc.aar
}

/** Which port each method belongs to (tests check every port has at least one method). */
export const METHOD_PORT: Record<keyof GrcPorts, PortId> = {
  posture: "grc.posture",
  frameworks: "grc.regulations",
  obligations: "grc.regulations",
  uploadRegulation: "grc.regulations.upload",
  policies: "grc.policies",
  generatePolicies: "grc.policies",
  mappings: "grc.mapping",
  gaps: "grc.gaps",
  traceability: "grc.traceability",
  risks: "grc.risks",
  setMethodology: "grc.risks",
  threatModels: "grc.threat-model",
  treatments: "grc.treatment",
  saveTreatment: "grc.treatment",
  optimize: "grc.optimizer",
  approvals: "grc.approvals",
  signApproval: "grc.approvals",
  bia: "grc.bia",
  saveBia: "grc.bia",
  siteRecommendations: "grc.continuity",
  auditSla: "grc.continuity",
  breachClocks: "grc.breach",
  csirtMatrix: "grc.breach",
  aars: "grc.aar",
};

export class PortNotConnectedError extends Error {
  constructor(readonly port: PortId) {
    super(`${port} is not connected: GRC has not published openapi.yaml yet`);
    this.name = "PortNotConnectedError";
  }
}

/** The binding in use today: every call is refused locally, nothing goes over the network. */
export const notConnected: GrcPorts = new Proxy({} as GrcPorts, {
  get: (_t, name: string) => () => Promise.reject(new PortNotConnectedError(METHOD_PORT[name as keyof GrcPorts] ?? ("grc.posture" as PortId))),
});

/** Ports bound to a real adapter. Empty until openapi.yaml lands (ai-governance is wired in 5.5). */
export const CONNECTED_PORTS: ReadonlySet<PortId> = new Set<PortId>();
export const isConnected = (p: PortId) => CONNECTED_PORTS.has(p);
