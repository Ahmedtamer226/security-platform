# Risk treatment, optimizer and CISO approvals (Phase 5, SRS M11)

## Treatment plans (`/treatments`)
Each plan has: risk, strategy, description, resources, estimated cost, expected reduction (residual-score points), owner, deadline, status, rationale, `mandatory`, `depends_on`.

| strategy | rule |
|---|---|
| mitigate / transfer / avoid | reduction 1 … (residual score − 1): a score cannot go below 1 |
| accept | reduction 0; goes straight to `PENDING_CISO_APPROVAL` |

Status flow: `proposed → planned → in_progress → completed` (completion needs evidence text) or `cancelled`.
- Completing a plan marks the risk `treated_pending_verification`. **The score itself only drops on evidence**, meaning a Blue containment or a Red retest, as in Phase 2. Nobody's say-so changes a risk score.
- A risk cannot be set to `accepted` through `PATCH /risks`; that returns 422.

## Optimizer (`POST /treatments/optimize`)
PuLP/CBC 0/1 integer programme:
```
max  Σ reduction_i·x_i        then  min Σ cost_i·x_i   (weight W = total cost + 1)
s.t. Σ cost_i·x_i ≤ budget
     x_i = 1                  mandatory
     x_i ≤ x_j                i depends on j
     Σ_{i on risk r} reduction_i·x_i ≤ residual_r − 1
```
- The response lists selected and rejected plans, total cost, total reduction, remaining budget, and one explanation per plan (for example "costs 2000, more than the 1000 left", "depends on …", or "risk already at its floor").
- `apply: true` moves the selected proposed plans to `planned`.
- An infeasible problem (mandatory plans over budget) returns 422.
- The arithmetic is code. `solve_exhaustive` checks every subset and is used in tests to prove PuLP's result is optimal.
- Master prompt example: A (2000/30), B (4000/50), C (5000/60), budget 10000 → **B + C**, cost 9000, reduction 110, 1000 left.

## CISO approval workflow (`/approvals`)
One workflow covers `risk_acceptance`, `policy_exception`, `bia_approval` and `aar_signoff`.
- A request is created `PENDING_CISO_APPROVAL` and stores a **snapshot** of exactly what is being approved.
- `POST /approvals/{id}/decision` requires:
  - a human with `approvals:decide` (CISO only; admin, SOC and service tokens get 403);
  - the person's **password again** (step-up confirmation);
  - a rationale of at least 20 characters;
  - that the CISO did not submit the request (409 otherwise);
  - that the subject has not changed since submission (409 otherwise; e.g. Blue lowered the risk meanwhile).
- The decision is stored with the approver, timestamp and rationale. It is signed with **HMAC-SHA256** over a canonical JSON record that includes the snapshot's SHA-256. `GET /approvals/{id}` re-verifies the signature (`signature_valid`).
- History (`approval_events`) is append-only, so rejected and withdrawn requests keep theirs. Every action is also in the audit log; the password never is.
- The LLM has no route to any of this.

`GRC_APPROVAL_SIGNING_KEY` (64 hex) sets the key. If it is unset, a key is derived from `ADMIN_SERVICE_TOKEN`. The signature proves the record is unchanged to anyone holding the key; it is not a qualified electronic signature.
