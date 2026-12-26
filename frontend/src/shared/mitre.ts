/**
 * MITRE ATT&CK reference for the techniques Blue detects. Generated from Blue's own triage
 * knowledge base (blue/src/blue_team/triage/mitre_kb.json): reference data, not results.
 * Regenerate if that file changes; tests/mitre.test.ts checks it is in sync.
 */
export type Technique = { id: string; name: string; tactics: string[] };

export const TECHNIQUES: Record<string, Technique> = {
  "T1021": { id: "T1021", name: "Remote Services (lateral movement)", tactics: ["Lateral Movement"] },
  "T1110": { id: "T1110", name: "Brute Force", tactics: ["Credential Access"] },
  "T1110.003": { id: "T1110.003", name: "Password Spraying", tactics: ["Credential Access"] },
  "T1558.003": { id: "T1558.003", name: "Kerberoasting", tactics: ["Credential Access"] },
  "T1557.002": { id: "T1557.002", name: "ARP Cache Poisoning", tactics: ["Credential Access", "Collection"] },
  "T1071.004": { id: "T1071.004", name: "Application Layer Protocol: DNS (tunneling)", tactics: ["Command and Control", "Exfiltration"] },
  "T1190": { id: "T1190", name: "Exploit Public-Facing Application", tactics: ["Initial Access"] },
  "T1059.007": { id: "T1059.007", name: "JavaScript", tactics: ["Execution"] },
  "T1548.003": { id: "T1548.003", name: "Sudo and Sudo Caching", tactics: ["Privilege Escalation"] },
  "T1053.003": { id: "T1053.003", name: "Scheduled Task/Job: Cron", tactics: ["Persistence"] },
  "T1543.002": { id: "T1543.002", name: "Create or Modify System Process: Systemd Service", tactics: ["Persistence"] },
  "T1059.004": { id: "T1059.004", name: "Unix Shell (reverse shell)", tactics: ["Execution", "Command and Control"] },
  "T1547.001": { id: "T1547.001", name: "Registry Run Keys", tactics: ["Persistence"] },
  "T1546.003": { id: "T1546.003", name: "WMI Event Subscription", tactics: ["Persistence"] },
  "T1136.001": { id: "T1136.001", name: "Create Account: Local Account", tactics: ["Persistence"] },
  "T1098": { id: "T1098", name: "Account Manipulation", tactics: ["Persistence", "Privilege Escalation"] },
};

/** Tactic order of the ATT&CK Enterprise matrix (only tactics Blue covers appear in the grid). */
export const TACTIC_ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Credential Access", "Lateral Movement", "Collection", "Command and Control", "Exfiltration"];

/** A sub-technique falls back to its parent (T1071.004 -> T1071) when only the parent is listed. */
export function technique(id: string): Technique | null {
  return TECHNIQUES[id] ?? TECHNIQUES[id.split(".")[0] ?? ""] ?? null;
}
