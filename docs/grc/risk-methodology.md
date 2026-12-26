# Risk calculation methodology

All risk numbers are computed by deterministic Python code (`app/modules/risk_engine/`).
The LLM never decides that a vulnerability exists, computes a score, or changes one.

**These are models inspired by ISO/IEC 27005, NIST SP 800-30 Rev.1 and OCTAVE Allegro.
They are not the official formulas of those documents**, which mostly define processes and
qualitative scales rather than one formula. The scales, weights and thresholds below are
our documented assumptions.

## Common shape

Every methodology implements the same interface (`Methodology.assess(RiskContext)`) and
returns:

- likelihood level 1–5 and impact level 1–5,
- `score = likelihood × impact` (1–25), so risks assessed by different methodologies stay
  comparable on one dashboard,
- a rating (`low` / `medium` / `high` / `critical`),
- an `explanation` listing every intermediate value. This is stored in the risk history.

Inputs (`RiskContext`) come only from the asset registry and the verified finding: asset
criticality tier, asset type, department, applicable standards, CVSS 3.1 score and vector
(the score is checked against the vector by GRC), proof of exploitation (always true for
API-03 findings), and the asset's SPOF dependent count.

The active methodology is set with `GRC_RISK_METHODOLOGY` (default
`iso27005_inspired_v1`). It is stored on every risk item, shown by
`GET /api/v1/risk-methodologies`, and `GET /api/v1/risks/{id}/compare` assesses a risk with
all three side by side.

## 1. ISO/IEC 27005-inspired (`iso27005_inspired_v1`, default)

Likelihood × consequence.

| CVSS base | 9.0–10 | 7.0–8.9 | 4.0–6.9 | 0.1–3.9 | 0.0 |
|---|---|---|---|---|---|
| Likelihood | 5 | 4 | 3 | 2 | 1 |

+1 when the attack vector is Network (`AV:N`), capped at 5.

| Tier | 1 Critical | 2 High | 3 Medium | 4 Low |
|---|---|---|---|---|
| Impact (consequence) | 5 | 4 | 3 | 2 |

Rating by score: 1–4 low, 5–9 medium, 10–16 high, 17–25 critical.

## 2. NIST SP 800-30-inspired (`nist800_30_inspired_v1`)

SP 800-30 separates the likelihood that a threat event is *initiated* from the likelihood
that it *results in adverse impact*.

- Likelihood of initiation: very high (5) if exploitation is verified and network-
  reachable, high (4) if verified but not network-reachable, otherwise moderate (3).
- Likelihood of adverse impact: from the CVSS band (same table as above, without +1).
- Overall likelihood: the rounded-up mean of the two. This combination is our assumption;
  SP 800-30 uses an assessment table for it.
- Impact: from the tier, +1 when 3 or more assets transitively depend on the asset (SPOF).
- Rating: a 5×5 risk table (likelihood × impact → very low … very high) modeled on the
  qualitative risk table in SP 800-30 Rev.1 Appendix I, mapped to our four ratings
  (very low/low → low, moderate → medium, high → high, very high → critical).
  **Check this table against the authorized SP 800-30 copy indexed in M08 before the
  oral exam.**

## 3. OCTAVE Allegro-inspired (`octave_allegro_inspired_v1`)

OCTAVE Allegro ranks impact areas and scores each consequence low / moderate / high
(1 / 2 / 3). The relative risk score is the sum of value × rank.

| Impact area | Rank (weight) | Value from asset data |
|---|---|---|
| Reputation | 5 | 3 if customer-facing type (web app, API, chatbot) in Sales, Customer Support, Digital Services or Finance; 2 if customer-facing type elsewhere; else 1 |
| Financial | 4 | 3 if PCI-DSS applies or department is Finance; else 1 |
| Productivity | 3 | tier 1 → 3, tier 2–3 → 2, tier 4 → 1; 3 if SPOF with 3+ dependents |
| Fines / legal | 2 | 3 if GDPR or Egypt PDPL applies; else 1 |
| Safety / health | 1 | 1 (lab assumption: no safety-of-life or OT systems) |

Relative score ranges 15–45 and maps to impact 1–5 in bands of 6 (15–20 → 1 … 39–45 → 5).
Probability: high (5) if verified, network-reachable and CVSS ≥ 7.0; medium (3) if
verified and either network-reachable or CVSS ≥ 4.0; else low (1). Rating by the score
thresholds above.

## Worked example: reflected XSS on `juice-shop.lab`

Tier 2, Sales, standards ISO-27001 / PCI-DSS / GDPR, CVSS 6.1 `AV:N`, no dependents.

| Methodology | Likelihood | Impact | Score | Rating |
|---|---|---|---|---|
| ISO 27005-inspired | 3+1 = 4 | 4 | 16 | high |
| NIST 800-30-inspired | ceil((5+3)/2) = 4 | 4 | 16 | high (table: high × high) |
| OCTAVE-inspired | medium = 3 | 40 → 5 | 15 | high |

## Residual risk after containment

Only `containment_status: "executed"` reduces risk. Containment lowers the likelihood
level by an assumed control effect; impact is unchanged. The new rating comes from the
risk's own methodology.

| Action | virtual_patch | isolate_host | block_ip | disable_user | none |
|---|---|---|---|---|---|
| Likelihood reduction | 2 | 2 | 1 | 1 | 0 |

+1 more when Blue's PoC retest for that finding is `patched` with control check `passed`.
Likelihood never goes below 1. Example: the XSS above, virtual patch and a patched retest
give 4 − 2 − 1 = 1, so residual 1 × 4 = 4 (low).

## SPOF analysis

`GET /api/v1/risk-analysis/spof` uses the registry's `depends_on` graph ("A depends on B":
B failing harms A). For each asset it reports direct and transitive dependents, the most
critical dependent tier, and whether it is an articulation point (removing it disconnects
the dependency graph; Tarjan's algorithm). The registry does not model redundancy
(failover pairs, clusters), so every asset with dependents is reported as a *potential*
SPOF. In the fixture, `core-sw01.corp.lab` has 12 transitive dependents. The articulation
points are `fw01`, `flask-lab`, `dc01` and `app01`.

## STRIDE

Each finding carries its STRIDE categories from Red. They are copied onto the risk item,
and `GET /api/v1/risk-analysis/stride` returns, per asset and category, the number of open
risks and the highest residual score.

## No double counting

- A duplicate `finding_id` is rejected with 409 before any risk change.
- An incident lowers risk only on its first executed revision (`residual_applied`).
- `risk_events` has a unique key (risk, source type, source id).
- Register edits (`PATCH /api/v1/risks/{id}`: owner, existing controls, status) never
  change scores. Risk acceptance is a CISO approval (Phase 5), not a status edit.

## Risk over time

`GET /api/v1/dashboard/risk` returns `trend`: running inherent and residual totals after
every risk change. A finding adds its score to both; a containment changes residual by
(after − before).

## CRAMM-, MEHARI- and EBIOS RM-inspired methods

Selectable with `GRC_RISK_METHODOLOGY` (`cramm_inspired_v1`, `mehari_inspired_v1`, `ebios_rm_inspired_v1`).
Each returns its weights in `GET /api/v1/risk-methodologies` and in every explanation.
They are team-defined simplifications, not the official methods.
