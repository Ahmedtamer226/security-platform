/** The GRC write and analysis workflows per page; field names follow GRC's request schemas. */
import type { Spec, Workflow } from "./actions";

const FRAMEWORKS = ["ISO-27001", "ISO-42001", "PCI-DSS", "GDPR", "NIST-800-53", "NIST-800-30", "EG-PDPL"] as const;
const METHODOLOGIES = ["iso27005_inspired_v1", "nist800_30_inspired_v1", "octave_allegro_inspired_v1", "cramm_inspired_v1", "mehari_inspired_v1", "ebios_rm_inspired_v1"] as const;
const UPLOADABLE = [...FRAMEWORKS, "OTHER"] as const;

const text = (name: string, label: string, more: Partial<Spec> = {}): Spec => ({ name, label, ...more });
const area = (name: string, label: string, more: Partial<Spec> = {}): Spec => ({ name, label, kind: "area", ...more });
const lines = (name: string, label: string, more: Partial<Spec> = {}): Spec => ({ name, label, kind: "lines", optional: true, hint: "one per line or comma separated", ...more });
const num = (name: string, label: string, more: Partial<Spec> = {}): Spec => ({ name, label, kind: "number", ...more });
const pick = (name: string, label: string, options: readonly string[], more: Partial<Spec> = {}): Spec => ({ name, label, kind: "select", options, ...more });
const from = (name: string, label: string, source: NonNullable<Spec["from"]>, more: Partial<Spec> = {}): Spec => ({ name, label, kind: "select", from: source, ...more });
const sign = (label: string): Spec => ({ name: "confirm", label, kind: "check" });

const DOCUMENT = from("document_id", "Document", ["/regulations/documents", "document_id", "framework_id", "title"]);
const POLICY = from("policy_id", "Policy", ["/policies", "policy_id", "level", "title", "status"]);
const requirement = (name: string, label: string) => from(name, label, ["/compliance/requirements", "requirement_id", "framework_id", "clause_id", "title"]);
const RISK = from("risk_id", "Risk", ["/risks?limit=500", "risk_id", "title", "status"]);
const ASSET = from("asset_id", "Asset", ["/assets", "asset_id", "hostname"]);
const RELATIONS = ["equivalent", "overlapping", "partial", "framework_specific"] as const;

export const REGULATION_FLOWS: Workflow[] = [
  { label: "Upload and index", method: "POST", path: "/regulations/documents", multipart: true, note: "PDF only. Needs a CISO or administrator account.", fields: [
    { name: "file", label: "Regulation file", kind: "file" }, pick("framework_id", "Framework", UPLOADABLE), text("title", "Title"),
    text("source_note", "Source", { hint: "where this copy came from and its licence" }), pick("access_level", "Access level", ["internal", "confidential", "restricted"], { optional: true }),
  ] },
  { label: "Show obligations", method: "GET", path: "/regulations/documents/{document_id}/obligations", fields: [DOCUMENT] },
  { label: "Import requirements", method: "POST", path: "/compliance/requirements/import", fields: [DOCUMENT] },
  { label: "Ask the knowledge base", method: "POST", path: "/regulations/ask", fields: [area("question", "Question")] },
];

export const POLICY_FLOWS: Workflow[] = [
  { label: "Generate hierarchy", method: "POST", path: "/policies/generate", fields: [text("topic", "Topic"), text("owner", "Owner"), lines("framework_ids", "Frameworks", { hint: FRAMEWORKS.join(", ") })] },
  { label: "Read document", method: "GET", path: "/policies/{policy_id}", fields: [POLICY] },
  { label: "Edit document", method: "PUT", path: "/policies/{policy_id}", load: "/policies/{policy_id}", fields: [POLICY, area("body", "Body"), text("change_note", "What changed")] },
  { label: "Submit for approval", method: "POST", path: "/policies/{policy_id}/submit", fields: [POLICY] },
  { label: "Approve or reject", method: "POST", path: "/policies/{policy_id}/decision", fields: [POLICY, pick("decision", "Decision", ["approve", "reject"]), area("rationale", "Rationale", { hint: "10+ characters" })] },
];

export const MAPPING_FLOWS: Workflow[] = [
  { label: "Add requirement", method: "POST", path: "/compliance/requirements", fields: [
    pick("framework_id", "Framework", UPLOADABLE), text("clause_id", "Clause"), text("title", "Title"), area("text", "Requirement text"), text("source_note", "Source", { hint: "10+ characters" }),
  ] },
  { label: "Set implementation status", method: "PUT", path: "/compliance/requirements/{requirement_id}/status", note: "“Implemented” needs supporting evidence and is refused while an open Red finding contradicts it.",
    fields: [
      requirement("requirement_id", "Requirement"), pick("implementation_status", "Status", ["not_assessed", "implemented", "partial", "missing"]),
      area("status_note", "Note", { optional: true }), pick("evidence_type", "Evidence type", ["policy", "finding", "incident", "risk", "document"], { optional: true }),
      text("evidence_ref", "Evidence ID", { optional: true }), text("evidence_note", "Evidence note", { optional: true }),
    ],
    body: ({ evidence_type, evidence_ref, evidence_note, ...rest }) => ({ ...rest, evidence: evidence_type ? [{ type: evidence_type, ref: evidence_ref ?? null, note: evidence_note ?? "" }] : [] }) },
  { label: "AI-draft a rationale", method: "POST", path: "/compliance/mappings/draft-rationale", note: "Draft only, with quotes from both clauses. Nothing is saved.", fields: [requirement("source_requirement_id", "Source"), requirement("target_requirement_id", "Target")] },
  { label: "Propose mapping", method: "POST", path: "/compliance/mappings", fields: [
    requirement("source_requirement_id", "Source"), pick("target_framework_id", "Target framework", UPLOADABLE), { ...requirement("target_requirement_id", "Target"), optional: true },
    pick("classification", "Classification", RELATIONS), area("rationale", "Rationale"), area("evidence_note", "Clause evidence", { optional: true, hint: "quote the clause text that supports it" }),
  ], body: ({ evidence_note, ...rest }) => ({ ...rest, supporting_evidence: evidence_note ? [{ type: "clause_text", note: evidence_note }] : [] }) },
  { label: "Review mapping", method: "POST", path: "/compliance/mappings/{mapping_id}/review", note: "You cannot review your own proposal.", fields: [
    from("mapping_id", "Mapping", ["/compliance/mappings", "mapping_id", "classification", "review_status", "rationale"]), pick("decision", "Decision", ["approve", "reject"]), area("note", "Review note"),
  ] },
];

export const GAP_FLOWS: Workflow[] = [
  { label: "Show gaps and drift", method: "GET", path: "/compliance/gap-analysis", fields: [] },
  { label: "Read an incident and its explanation", method: "GET", path: "/incidents/{incident_id}", fields: [from("incident_id", "Incident", ["/incidents", "incident_id", "containment_status", "detected_at"])] },
  { label: "Trace a requirement", method: "GET", path: "/compliance/traceability?requirement_id={requirement_id}", fields: [requirement("requirement_id", "Requirement")] },
];

export const RISK_FLOWS: Workflow[] = [
  { label: "Compare methodologies", method: "GET", path: "/risks/{risk_id}/compare", fields: [RISK] },
  { label: "Show methods and weights", method: "GET", path: "/risk-methodologies", fields: [] },
  { label: "Select methodology", method: "PUT", path: "/risks/{risk_id}/methodology", note: "Rescores this risk; reductions already earned are kept.", fields: [RISK, pick("methodology", "Methodology", METHODOLOGIES)] },
  { label: "Show threat model", method: "GET", path: "/threat-model", fields: [] },
  { label: "AI-suggest threats", method: "POST", path: "/threat-model/{asset_id}/ai-suggestions", fields: [ASSET] },
  { label: "Update risk", method: "PATCH", path: "/risks/{risk_id}", fields: [
    RISK, text("risk_owner", "Owner", { optional: true }), lines("existing_controls", "Existing controls"), pick("status", "Status", ["open", "closed"], { optional: true }), text("closure_reason", "Closure reason", { optional: true }),
  ] },
];

const TREATMENT = from("treatment_id", "Treatment", ["/treatments", "treatment_id", "strategy", "status", "description"]);
export const TREATMENT_FLOWS: Workflow[] = [
  { label: "Record treatment", method: "POST", path: "/treatments", fields: [
    RISK, pick("strategy", "Strategy", ["mitigate", "transfer", "avoid", "accept"]), area("description", "Plan"), num("estimated_cost", "Estimated cost"),
    num("expected_reduction", "Expected risk reduction", { optional: true }), text("owner", "Owner"), { name: "deadline", label: "Deadline", kind: "date" }, area("rationale", "Rationale"),
  ] },
  { label: "Update treatment", method: "PATCH", path: "/treatments/{treatment_id}", fields: [TREATMENT, pick("status", "Status", ["proposed", "planned", "in_progress", "completed", "cancelled"]), text("completion_evidence", "Completion evidence", { optional: true })] },
  { label: "Optimise portfolio", method: "POST", path: "/treatments/optimize", fields: [num("budget", "Budget cap"), { name: "apply", label: "Apply the selection to the plan", kind: "check" }] },
];

const APPROVAL = from("request_id", "Request", ["/approvals", "request_id", "request_type", "title", "status"]);
export const APPROVAL_FLOWS: Workflow[] = [
  { label: "Sign decision", method: "POST", path: "/approvals/{request_id}/decision", note: "CISO only. Your password is asked again and sent to GRC only.", fields: [
    APPROVAL, pick("decision", "Decision", ["approve", "reject"]), area("rationale", "Rationale", { hint: "20+ characters" }),
    { name: "password", label: "Your password", kind: "password" }, sign("I am the accountable Risk Owner/CISO and sign this decision"),
  ] },
  { label: "Request a policy exception", method: "POST", path: "/approvals/policy-exceptions", fields: [POLICY, text("title", "Title"), area("justification", "Justification", { hint: "20+ characters" }), { name: "valid_until", label: "Valid until", kind: "date" }] },
  { label: "Withdraw request", method: "POST", path: "/approvals/{request_id}/withdraw", fields: [APPROVAL, text("note", "Note")] },
];

const BIA = from("bia_id", "BIA entry", ["/bia", "bia_id", "process_name", "status"]);
const IMPACTS = ["financial", "operational", "legal_regulatory", "reputational", "safety"].map((k) => num(`impact_ratings.${k}`, `Impact: ${k.replace("_", " ")} (1-5)`));
export const CONTINUITY_FLOWS: Workflow[] = [
  { label: "Save BIA entry", method: "POST", path: "/bia", note: "GRC refuses any entry where RTO + WRT exceeds MTD.", fields: [
    text("process_name", "Process"), area("description", "Description"), text("process_owner", "Owner"), lines("asset_ids", "Asset IDs"),
    num("mtd_minutes", "Max tolerable downtime, minutes"), num("rto_minutes", "Recovery time, minutes"), num("wrt_minutes", "Work recovery time, minutes"), num("rpo_minutes", "Recovery point, minutes"), ...IMPACTS,
  ] },
  { label: "Submit BIA for approval", method: "POST", path: "/bia/{bia_id}/submit", fields: [BIA, area("justification", "Justification")] },
  { label: "Recovery site recommendation", method: "GET", path: "/bia/{bia_id}/dr-recommendation", fields: [BIA] },
  { label: "Audit a vendor SLA", method: "POST", path: "/bcm/sla", multipart: true, note: "PDF only.", fields: [{ name: "file", label: "SLA document", kind: "file" }, text("vendor", "Vendor"), text("title", "Title"), { ...BIA, optional: true }] },
];

const MEMBER = from("member_id", "CSIRT member", ["/csirt/members", "member_id", "display_name", "role"]);
const INCIDENT = from("incident_id", "Incident", ["/incidents", "incident_id", "containment_status", "detected_at"]);
const BREACH = from("breach_id", "Breach case", ["/breaches", "breach_id", "title", "status"]);
export const BREACH_FLOWS: Workflow[] = [
  { label: "Open breach case", method: "POST", path: "/breaches", fields: [
    text("title", "Title"), { ...INCIDENT, optional: true }, text("jurisdiction", "Jurisdiction"), pick("regulation", "Regulation", ["GDPR", "EG-PDPL"]),
    { name: "discovered_at", label: "Discovered at", kind: "datetime" }, { name: "aware_at", label: "Aware at", kind: "datetime" },
    { name: "personal_data_involved", label: "Personal data is involved", kind: "check" }, pick("risk_to_individuals", "Risk to individuals", ["unlikely", "likely", "high"]), text("responsible", "Responsible person"),
  ] },
  { label: "Record notification", method: "POST", path: "/breaches/{breach_id}/notified", note: "GRC does not notify any authority; record what a person sent.", fields: [BREACH, { name: "notified_at", label: "Notified at", kind: "datetime" }, text("authority_reference", "Authority reference")] },
  { label: "Record not required", method: "POST", path: "/breaches/{breach_id}/not-required", fields: [BREACH, area("rationale", "Rationale", { hint: "20+ characters" })] },
  { label: "Configure a deadline rule", method: "PUT", path: "/breach-rules/{regulation}", note: "Cite a chunk of the indexed law; GRC never invents a statutory period.", fields: [
    pick("regulation", "Regulation", ["EG-PDPL", "GDPR"]), num("deadline_hours", "Deadline (hours)"), text("authority", "Authority"), area("trigger", "Trigger"), text("citation", "Citation"), from("citation_chunk_id", "Cited provision", ["/compliance/requirements", "chunk_id", "framework_id", "clause_id", "title"]),
  ] },
  { label: "Add CSIRT member", method: "POST", path: "/csirt/members", fields: [
    text("display_name", "Name"), pick("role", "Role", ["incident_commander", "lead_analyst", "analyst", "forensics", "communications", "legal", "it_operations", "management"]), num("escalation_level", "Escalation level"), text("contact", "Contact"),
  ] },
  { label: "Assign to incident", method: "POST", path: "/csirt/assignments", fields: [INCIDENT, MEMBER] },
  { label: "Escalation status of an incident", method: "GET", path: "/csirt/incidents/{incident_id}", fields: [INCIDENT] },
];

const AAR = from("aar_id", "Review", ["/aar", "aar_id", "exercise_run_id", "status"]);
export const AAR_FLOWS: Workflow[] = [
  { label: "Draft a review", method: "POST", path: "/aar", fields: [from("exercise_run_id", "Exercise", ["/exercises", "exercise_run_id", "name", "status"])] },
  { label: "Read a review", method: "GET", path: "/aar/{aar_id}", fields: [AAR] },
  { label: "Record lessons learned", method: "PUT", path: "/aar/{aar_id}/lessons", fields: [AAR, { name: "lessons_learned", label: "Lessons (one per line)", kind: "lines" }] },
  { label: "Submit for sign-off", method: "POST", path: "/aar/{aar_id}/submit", fields: [AAR, area("justification", "Justification")] },
];

const MODEL = from("model_id", "Model", ["/ai-models", "model_id", "team", "name", "approval_status"]);
export const AI_MODEL_FLOWS: Workflow[] = [
  { label: "Read model record", method: "GET", path: "/ai-models/{model_id}", fields: [MODEL] },
  { label: "Update assessment", method: "PATCH", path: "/ai-models/{model_id}", note: "Needs an administrator account. Changing an approved model returns it to pending review.", fields: [
    MODEL, lines("autonomy_privilege_limits", "Privilege limits", { hint: "one per line" }), area("data_minimisation", "Data minimisation", { optional: true }),
    pick("gdpr", "GDPR", ["not_assessed", "compliant", "gaps", "not_applicable"]), pick("pdpl", "Egypt PDPL", ["not_assessed", "compliant", "gaps", "not_applicable"]),
  ], body: ({ gdpr, pdpl, ...rest }) => ({ ...rest, privacy_compliance: [{ regulation: "GDPR", status: gdpr }, { regulation: "EG-PDPL", status: pdpl }] }) },
  { label: "Approve, reject or retire", method: "POST", path: "/ai-models/{model_id}/review", fields: [MODEL, pick("decision", "Decision", ["approve", "reject", "retire"]), area("notes", "Notes", { hint: "10+ characters" })] },
];
