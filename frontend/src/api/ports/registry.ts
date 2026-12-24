/**
 * GRC integration ports (M08-M12). Each port names a capability a page needs; it has NO URL.
 * When GRC publishes openapi.yaml, an adapter binds each port to its documented endpoint and the
 * page switches from "Awaiting backend integration" to live data. Increment 5.4 adds the typed
 * interfaces; this registry is the single list pages and the coverage report read from.
 */
export type PortId =
  | "grc.posture"
  | "grc.regulations"
  | "grc.regulations.upload"
  | "grc.policies"
  | "grc.ai-governance"
  | "grc.mapping"
  | "grc.gaps"
  | "grc.traceability"
  | "grc.risks"
  | "grc.threat-model"
  | "grc.treatment"
  | "grc.optimizer"
  | "grc.approvals"
  | "grc.bia"
  | "grc.continuity"
  | "grc.breach"
  | "grc.aar";

export const PORTS: Record<PortId, { srs: string[]; purpose: string }> = {
  "grc.posture": { srs: ["M10-03", "M10-04"], purpose: "Inherent and residual risk, before/after deltas" },
  "grc.regulations": { srs: ["M08-01"], purpose: "Core regulatory baselines and their controls" },
  "grc.regulations.upload": { srs: ["M08-02"], purpose: "Unseen regulation PDF → obligations with citations" },
  "grc.policies": { srs: ["M08-03"], purpose: "Policy → Standard → SOP hierarchy" },
  "grc.ai-governance": { srs: ["M08-04"], purpose: "AI model governance registry (ISO 42001, PDPL)" },
  "grc.mapping": { srs: ["M09-01", "M09-02"], purpose: "Cross-framework mapping with rationale" },
  "grc.gaps": { srs: ["M09-03"], purpose: "Compliance gaps and drift" },
  "grc.traceability": { srs: ["M09-04"], purpose: "Clause → control → policy → evidence → risk graph" },
  "grc.risks": { srs: ["M10-01"], purpose: "Risk register and ISRM methodology" },
  "grc.threat-model": { srs: ["M10-02"], purpose: "STRIDE and SPOF analysis" },
  "grc.treatment": { srs: ["M11-01"], purpose: "Four-strategy risk treatment" },
  "grc.optimizer": { srs: ["M11-02"], purpose: "Budget-constrained safeguard optimizer" },
  "grc.approvals": { srs: ["M11-03"], purpose: "CISO sign-off (PENDING_CISO_APPROVAL)" },
  "grc.bia": { srs: ["M12-01"], purpose: "BIA timeline and data-loss validation" },
  "grc.continuity": { srs: ["M12-02"], purpose: "Off-site recommender and SLA auditor" },
  "grc.breach": { srs: ["M12-03"], purpose: "CSIRT matrix and breach notification clocks" },
  "grc.aar": { srs: ["M12-04"], purpose: "Automated after-action reviews" },
};
