import { z } from "zod";

/**
 * What each GRC page expects to receive through its port (M08-M12).
 *
 * These are the UI's EXPECTED shapes, written from the SRS acceptance criteria. GRC has not published
 * openapi.yaml yet, so none of this is a contract: when it lands, each schema is reconciled with the
 * documented response (and the adapter maps field names if they differ). Objects are loose so an
 * additive GRC field never breaks a page. Nothing here is ever filled with sample values.
 */

const Id = z.string();
const Ts = z.string();

// ---------------------------------------------------------------- M08 regulatory knowledge
export const CORE_FRAMEWORKS = ["ISO/IEC 27001", "ISO/IEC 42001", "PCI-DSS", "GDPR", "NIST SP 800-53", "NIST SP 800-30", "Egypt PDPL (Law 151/2020)"] as const; // M08-01

export const Framework = z.looseObject({
  framework_id: Id,
  name: z.string(),
  version: z.string().nullable().optional(),
  origin: z.enum(["core", "uploaded"]),
  control_count: z.number().int(),
  indexed_at: Ts.nullable().optional(),
});
export type Framework = z.infer<typeof Framework>;

export const Obligation = z.looseObject({
  obligation_id: Id,
  framework_id: Id,
  clause: z.string(),
  text: z.string(),
  citation: z.looseObject({ page: z.number().int().nullable(), article: z.string().nullable() }), // M08-02: page/article citation
});
export type Obligation = z.infer<typeof Obligation>;

export const UploadResult = z.looseObject({ framework: Framework, obligations: z.array(Obligation) });

export const PolicyTier = z.enum(["policy", "standard", "sop"]); // M08-03: Policy -> Standard -> SOP
export const PolicyNode = z.looseObject({
  node_id: Id,
  tier: PolicyTier,
  title: z.string(),
  parent_id: Id.nullable(),
  control_ids: z.array(Id).default([]),
  body: z.string().optional(),
  version: z.string().optional(),
});
export type PolicyNode = z.infer<typeof PolicyNode>;

// ---------------------------------------------------------------- M09 compliance intelligence
export const MAPPING_RELATIONS = ["Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific"] as const; // M09-01
export const ControlMapping = z.looseObject({
  mapping_id: Id,
  source: z.looseObject({ framework: z.string(), control_id: z.string() }),
  targets: z.array(z.looseObject({ framework: z.string(), control_id: z.string() })), // 1-to-many and many-to-1
  relation: z.enum(MAPPING_RELATIONS),
  rationale: z.string(), // M09-02: substantive legal/technical rationale…
  clause_evidence: z.array(z.string()).min(1), // …with clause evidence, never similarity alone
});
export type ControlMapping = z.infer<typeof ControlMapping>;

export const ComplianceGap = z.looseObject({
  gap_id: Id,
  control_id: z.string(),
  satisfies: z.string(), // framework A
  misses: z.string(), // framework B
  nuance: z.string(),
  drift: z.boolean(), // M09-03: flagged when a Red exploit succeeds against the control
  finding_ids: z.array(Id).default([]),
});
export type ComplianceGap = z.infer<typeof ComplianceGap>;

export const TraceChain = z.looseObject({
  clause: z.string(),
  control_id: z.string(),
  policy_node_id: Id.nullable(),
  evidence: z.array(z.looseObject({ kind: z.enum(["red_finding", "blue_incident"]), id: Id })),
  risk_id: Id.nullable(),
}); // M09-04: Clause -> Control -> Policy/SOP -> Red/Blue evidence -> Risk
export type TraceChain = z.infer<typeof TraceChain>;

// ---------------------------------------------------------------- M10 ISRM and threat modelling
export const METHODOLOGIES = [
  { id: "octave-allegro", label: "OCTAVE Allegro" },
  { id: "cramm", label: "CRAMM" },
  { id: "mehari", label: "MEHARI" },
  { id: "ebios", label: "EBIOS" },
  { id: "iso27005-nist80030", label: "ISO 27005 / NIST SP 800-30" },
] as const; // M10-01
export type MethodologyId = (typeof METHODOLOGIES)[number]["id"];

export const STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"] as const;

export const Risk = z.looseObject({
  risk_id: Id,
  title: z.string(),
  asset_id: Id,
  methodology: z.string(),
  weights: z.record(z.string(), z.number()).default({}), // M10-01: transparent parameter weights
  likelihood: z.number(),
  impact: z.number(),
  inherent: z.number(),
  residual: z.number(),
  stride: z.array(z.string()).default([]),
  owner: z.string().nullable(),
  treatment: z.string().nullable(),
  status: z.string(),
  updated_at: Ts,
});
export type Risk = z.infer<typeof Risk>;

export const ThreatModel = z.looseObject({
  asset_id: Id,
  spof: z.boolean(), // M10-02
  depends_on: z.array(Id).default([]),
  threats: z.array(z.looseObject({ stride: z.string(), description: z.string() })),
});
export type ThreatModel = z.infer<typeof ThreatModel>;

export const PostureDelta = z.looseObject({
  asset_id: Id,
  hostname: z.string(),
  inherent_before: z.number(),
  inherent_after: z.number(), // M10-03: raised by verified Red findings
  residual_after: z.number(), // M10-04: lowered by Blue containment / patching
  finding_ids: z.array(Id).default([]),
  incident_ids: z.array(Id).default([]),
  computed_at: Ts,
});
export type PostureDelta = z.infer<typeof PostureDelta>;

// ---------------------------------------------------------------- M11 treatment and sign-off
export const STRATEGIES = ["mitigate", "transfer", "avoid", "accept"] as const; // M11-01
export const Treatment = z.looseObject({
  risk_id: Id,
  strategy: z.enum(STRATEGIES),
  detail: z.string(),
  cost: z.number().nullable(),
  status: z.string(),
});
export type Treatment = z.infer<typeof Treatment>;

export const OptimizerResult = z.looseObject({
  budget: z.number(),
  method: z.string(), // e.g. knapsack / ILP (M11-02)
  selected: z.array(z.looseObject({ safeguard_id: Id, name: z.string(), cost: z.number(), risk_reduction: z.number() })),
  total_cost: z.number(),
  total_reduction: z.number(),
});
export type OptimizerResult = z.infer<typeof OptimizerResult>;

export const ApprovalStatus = z.enum(["PENDING_CISO_APPROVAL", "APPROVED", "REJECTED"]); // M11-03
export const Approval = z.looseObject({
  approval_id: Id,
  kind: z.enum(["risk_acceptance", "policy_exception"]),
  subject: z.string(),
  risk_id: Id.nullable(),
  requested_by: z.string(),
  requested_at: Ts,
  status: ApprovalStatus,
  signed_by: z.string().nullable(),
  rationale: z.string().nullable(),
});
export type Approval = z.infer<typeof Approval>;

// ---------------------------------------------------------------- M12 continuity, breach, AAR
export const BiaEntry = z.looseObject({
  asset_id: Id,
  rto_minutes: z.number(),
  wrt_minutes: z.number(),
  mtd_minutes: z.number(),
  rpo_minutes: z.number(),
});
export type BiaEntry = z.infer<typeof BiaEntry>;

export const SITE_TYPES = ["Cold", "Warm", "Hot", "Mirrored", "Shared"] as const; // M12-02
export const SiteRecommendation = z.looseObject({ asset_id: Id, site: z.enum(SITE_TYPES), reason: z.string(), est_cost: z.number().nullable() });
export const SlaFlag = z.looseObject({ clause: z.string(), issue: z.enum(["vague_uptime", "unenforceable_penalty", "missing_penalty", "other"]), explanation: z.string() });

export const BreachClock = z.looseObject({
  case_id: Id,
  incident_id: Id.nullable(),
  regime: z.enum(["GDPR", "PDPL"]),
  aware_at: Ts,
  deadline_at: Ts,
  status: z.enum(["open", "notified", "not_required"]),
});
export type BreachClock = z.infer<typeof BreachClock>;
export const CsirtRole = z.looseObject({ role: z.string(), holder: z.string().nullable(), escalation_order: z.number().int() });

export const Aar = z.looseObject({
  incident_id: Id,
  sla: z.looseObject({ mttd_sec: z.number().nullable(), mttc_sec: z.number().nullable(), mttr_sec: z.number().nullable() }),
  met: z.looseObject({ mttd: z.boolean().nullable(), mttc: z.boolean().nullable(), mttr: z.boolean().nullable() }),
  summary: z.string(),
  recommendations: z.array(z.string()),
  policy_updates: z.array(z.string()).default([]),
});
export type Aar = z.infer<typeof Aar>;
