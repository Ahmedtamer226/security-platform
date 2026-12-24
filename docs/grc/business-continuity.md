# Business continuity (Phase 6, SRS M12)

## BIA (`/bia`)
- **Hard invariant: RTO + WRT ≤ MTD.** It is checked in code (`bia_rules.bia_errors`, 422 on `/rto_minutes` with the sum in the message) and also as a database CHECK constraint.
- **RPO is validated on its own** (≥ 0 whole minutes) and is never part of that sum.
- Impact ratings 1–5 in five areas; the worst area sets the class (5 critical, 4 high, 3 medium, ≤2 low).
- Associated assets are checked against the registry. A BIA looser than an asset's MTD/RPO produces a warning, not an error.
- Every edit is a new version with a full snapshot (`history`). Editing an approved BIA returns it to draft. Approval is a CISO decision through `/approvals` (type `bia_approval`).
- `GET /bia/report` summarises all processes and the margin to MTD.

## DR site (`GET /bia/{id}/dr-recommendation?budget=low|medium|high|very_high`)
Recommends the cheapest site type that normally meets **both** RTO and RPO:

| site | cost | typical best RTO | typical best RPO |
|---|---|---|---|
| cold | low | ~3 days | ~24 h |
| warm | medium | ~12 h | ~4 h |
| hot | high | ~1 h | ~15 min |
| mirrored | very high | ~0 | ~0 |

- Tier-1 assets or critical impact need at least a hot site; tier 2 or high impact need at least warm.
- If the budget is too small, the requirement-driven site is still recommended, with `budget_gap: true` and the best affordable option and what it fails.
- These are planning assumptions, not vendor costs or guarantees.

## SLA scan (`POST /bcm/sla`, multipart PDF)
The same PDF checks as regulations, then a **deterministic keyword scan** with the original line and page for every flag. It looks for:
- uptime % (and the minutes of downtime it allows per 30 days);
- recovery-time and recovery-point commitments;
- service credits and their caps;
- "sole remedy" clauses;
- vague wording ("commercially reasonable", "best efforts", "where possible", …);
- broad exclusions;
- **missing** commitments.

With `bia_id` it also flags commitments looser than the BIA's RTO, RPO or MTD. Vague and one-sided clauses are marked `requires_legal_review`. The scanner draws no legal conclusions and uses no LLM.

## CSIRT (`/csirt/...`)
- Synthetic roster (`shared/fixtures/grc/csirt.json`) with roles, responsibilities and escalation levels 1–3.
- Incident assignments track a response status (`assigned → acknowledged → investigating → containing → recovering → closed`) and notes.
- The suggested escalation is 3 for tier-1 assets or a personal-data breach, 2 for tier 2, else 1.
- The incident board lists the roles still missing.
- Only the assigned member (linked by username) or a CSIRT manager can update an assignment.

## Breach notification (`/breaches`, `/breach-rules`)
- **GDPR** is built in: Article 33(1), 72 hours from awareness, unless the breach is unlikely to result in a risk to individuals.
  - With risk recorded as `unlikely`, the breach stays in `assessment` with a provisional deadline until a CISO records a `not-required` determination with rationale.
  - With no personal data, there is no clock.
- **Egypt PDPL** has **no built-in deadline**. A CISO configures it with `PUT /breach-rules/EG-PDPL`, and the rule must cite an indexed chunk of the law. Until then breaches show `deadline_unconfigured`; once configured, waiting breaches get their deadline.
- Responses include `deadline_at`, `remaining_seconds` and a level (`ok`, `warning` ≤24 h, `critical` ≤6 h, `overdue`, then `met`/`late` after notification) for live countdowns.
- **GRC never submits a notification.** A person notifies through the official channel and records the time and reference.

## After-Action Review (`/aar`)
- Generated automatically as a draft when an exercise ends. `POST /aar` makes a new version.
- Built only from Blue incident revisions and Red findings. Contents:
  - timeline: attack, finding, detection, containment, retest, recovery;
  - MTTD/MTTC/MTTR per incident (from the incident, or derived from its timestamps) and mean/median/max;
  - SLA performance against `shared/fixtures/grc/sla_targets.json` (per asset tier; lab planning targets to confirm with the team);
  - findings and whether Blue detected them;
  - containment effectiveness and remaining high/critical risks.
- **Recommendations come from explicit rules.** Each cites its evidence ids: detection gap, SLA miss, failed containment, unresolved incident, unverified fix, remaining risk.
- Lessons learned are written by people. Sign-off is a CISO decision (`aar_signoff`); editing after sign-off returns the AAR to draft.
- `GET /aar/{id}/pdf` exports the PDF. It is marked DRAFT until signed, and shows the signer and signature once approved.
