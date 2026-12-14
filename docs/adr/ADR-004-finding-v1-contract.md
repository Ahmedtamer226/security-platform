# ADR-004: Finding v1.0 contract (API-03 request body)

**Status:** Proposed: all design decisions resolved (D1–D8, and Q1–Q10 under the team's delegation, 2026-12-12); pending Ahmed's final review. Shared-contract parts take effect only through the three-member `/shared/` approval (see "Formal approval and remaining assumptions"). **Implementation:** steps 3–7 and the generated models of D8 implemented locally as uncommitted drafts (2026-12-12); nothing is approved, committed or used for integration (see "Implementation status") · **Date:** 2026-12-12 · **Owner:** Ahmed Tamer (Red)

Source tags: **[SRS]** official SRS, **[PLAN]** Capstone Team Plan, **[STD]** Shared Technical
Standards v1.0 (approved by all three members), **[ADR]** ADRs (ADR-001 and ADR-003 accepted;
ADR-002 proposed for the team schema freeze), **[DEC]** a decision taken on 2026-12-12 by the
owner or, for Q1–Q10, under the team's delegation (Ahmed, Youssef and Hamo agreed to let the
technical decisions be made in this ADR; reported by Ahmed), **[REC]** a recommendation in
this ADR, **[ASSUMPTION]** a provisional default where information from another team is not
available; it is not a claim that the other team has implemented or confirmed it.

## Context

M04-04 exports verified findings to GRC through API-03 [SRS M01-04, M04-04]. The field list
comes from [PLAN p.2, p.16]; types and cross-field rules are fixed by [STD §6.1]. The PoC
inside a finding is the PoC v1.0 object of ADR-003. Finding and its fixtures live in
`/shared/`, so all three members approve changes [STD §11]. Ahmed writes them; Hamo owns
finding validation at GRC and the API response schemas in `openapi.yaml` [STD §11].

Implementation steps 3–7 exist locally as **uncommitted drafts** (see "Implementation status").
The shared schema and fixtures are proposals for the three-member `/shared/` review, not
approved contracts; the Red code is local and is not used for integration.

**Approval scope.** The team delegated the open technical questions (Q1–Q10) to this ADR, so
their answers below are decisions, not options. Two things still separate a decision from a
change in effect:

* Changes to `/shared/` (schemas, fixtures, `openapi.yaml`) take effect only when all three
  members approve the `/shared/` pull request [STD §10 merge rules, §11]. That approval is the
  formal record of the delegated decisions.
* Behaviour that GRC must implement is decided here, but **GRC's implementation does not exist
  yet** and is not claimed. Until it does, those items are labelled **[ASSUMPTION]** for
  GRC's side, and Red enforces every rule itself.

## Decision

### Shape

`shared/contracts/schemas/finding.schema.json` (JSON Schema 2020-12), the model generated
from it, and the Red layer `red/src/red_team/models/finding.py` built on that model (D8) carry exactly the **16** fields of [STD §6.1] (the
plan's 15 plus `schema_version`). No other field is sent: no severity, no `received_at`, no
export state, no LLM output. Every field is required. The only nullable value defined by
§6.1 itself is `chain_steps[].mitre_attack_id`, which is always present and is `null` when
empty [STD §6]. Nested evidence and PoC objects keep their own nullable fields (for example
`evidence.artifact_ref`), as defined by the PoC v1.0 contract [ADR-003].

| Field | Type and rule | Enforced by | Source |
|---|---|---|---|
| `schema_version` | `"1.0"` | schema, model | [STD §2, §6.1] |
| `finding_id`, `exercise_run_id`, `asset_id` | canonical lowercase UUID v4. Red creates `finding_id`; GRC creates the other two; never rewritten | schema, model | [PLAN p.2, p.16] [STD §2] |
| `title` | string, 5–200 characters | schema, model | [STD §6.1] |
| `cwe` | `^CWE-[0-9]{1,5}$`, set in code, never by the LLM | schema, model | [SRS M04-04, A-03] [PLAN p.6] [STD §6] |
| `stride` | 1–6 unique values from `spoofing, tampering, repudiation, information_disclosure, denial_of_service, elevation_of_privilege` | schema (`uniqueItems`), model | [SRS M04-04] [STD §2, §6.1] |
| `mitre_attack_id` | `^T[0-9]{4}(\.[0-9]{3})?$`, set in code | schema, model | [SRS M04-04] [STD §6] |
| `cvss_vector` | CVSS 3.1 base vector pattern | schema, model | [SRS M04-04] [STD §6] |
| `cvss_score` | 0.0–10.0, one decimal (no `multipleOf`), **and equal to the score computed from `cvss_vector` (D4)**. Red does not export 0.0 (D6, Q8) | range in schema; one decimal and D4 in the model and GRC | [STD §6.1] [ADR-003 A3] [DEC D4, Q8] |
| `verified` | exactly JSON `true`; anything else is 422 `not_verified`. The model uses a strict check: Pydantic's bare `Literal[True]` accepts `1` and `1.0` (tested) | schema `const: true`, model | [SRS M01-04, M04-03] [STD §6.1, §7] |
| `evidence` | PoC evidence shape, **equal** to `poc.evidence` | shape in schema; equality in the model and GRC | [STD §6.1] |
| `poc` | a PoC v1.0 object with `replay.status = "verified"` [STD] **and** `replay.result = "vulnerable"` (D1). Typed `PocReplay` in the model | schema `$ref` + `allOf` (Q6), model | [STD §5, §6.1] [ADR-003 A1] [DEC D1, Q6] |
| `chain_steps` | 1–10 items of `{order, poc_step_id, mitre_attack_id, description}`, with the D5 rules | sizes and item shape in schema; D5 ordering in the model and GRC | [SRS M04-04] [STD §6.1] [DEC D5] |
| `chain_steps[].order` | integer ≥ 1, sequential 1..n | schema (minimum), model | [STD §6.1] [DEC D5] |
| `chain_steps[].poc_step_id` | `^s([1-9]\|10)$`, unique, exists in `poc.steps` | pattern in schema; the rest in the model and GRC | [STD §6.1] [DEC D5] |
| `chain_steps[].mitre_attack_id` | mitre pattern or `null`; the key is always present | schema (required, nullable), model | [STD §6, §6.1] |
| `chain_steps[].description` | string, 1–300 characters. The maximum is [STD §6.1]; the minimum of 1 is added by D5 (Q1) | schema, model | [STD §6.1] [DEC D5, Q1] |
| `detected_at` | UTC timestamp, whole seconds on output; meaning and ordering in D2 (Q5) | schema, model | [PLAN p.2] [STD §2] [DEC Q5] |
| `sarif` | SARIF 2.1.0 log with exactly the [STD §6.1] structure, every object closed (D3, Q2): `version: "2.1.0"`; one run with `tool.driver{name, version}`; one result `{ruleId, level, message{text}}`; `ruleId == cwe` [STD] | schema (shape); model (shape and `ruleId == cwe`; Red-internal: `message.text == title`, D6 `level`); official schema in CI (Q10) | [SRS M01-04, M04-04] [PLAN p.16, p.18] [STD §6.1] [DEC D3, Q2] |

Cross-field rules of [STD §6.1]. Rules 1–4 are each a 422 at GRC; item 5 is a note, not a
validation rule:

1. `poc.finding_id`, `poc.asset_id`, `poc.exercise_run_id` equal the top-level IDs.
2. `cwe`, `mitre_attack_id`, `cvss_vector`, `cvss_score` equal `poc.vulnerability`.
3. `evidence` equals `poc.evidence`.
4. Every `chain_steps[].poc_step_id` exists in `poc.steps`.
5. GRC derives severity from `cvss_score`; Red does not send one.

### PoC boundary (A1 carried into Finding)

* The model field is `poc: PocReplay`: never `PocBase`, `PocCandidate`, a union, `Any` or a
  dict [ADR-003 A1] [DEC]. A `PocReplay` field already rejects a `PocCandidate` object on
  every Pydantic validation path tested in the B1 review.
* A Finding validator also requires `poc.replay.status is VERIFIED` and
  `poc.replay.result is VULNERABLE` (D1). The PoC schema still allows `status: "unverified"`,
  so the `PocReplay` type alone is not enough.
* No `model_construct()` for Finding or PoC objects anywhere in the export or integration
  path [DEC]. A test scans the export package source and fails if the name appears.
* **ID reuse policy:** Red never reuses a `finding_id` or a `poc_id`. Each PoC belongs to
  exactly one finding. A corrected PoC is a new finding with a **new `poc_id` and a new
  `finding_id`**. GRC's 409 check covers only `finding_id`, so Red guarantees `poc_id`
  uniqueness itself (UUID v4 from a cryptographic source, generated once per PoC)
  [STD §2 ID creators, §5] [REC].
* The PoC is final at POST [STD §5].

### Export guard [REC]

The export guard is the last Red step before data leaves for GRC.

1. The Finding is dumped to JSON once. These bytes are what Red queues and sends.
2. **Re-validation at runtime:** the bytes are parsed back with `Finding.model_validate_json`.
   This applies every schema-equivalent rule plus the cross-field rules, and catches nested
   mutation after construction, which `validate_assignment` does not see.
3. The D7 secret checks, the 0.0-score rule (D6, Q8) and the size cap (below) run on the same
   bytes. Which checks run when is fixed by item 5.
4. **No runtime JSON Schema validation [DEC].** Runtime re-validation uses the Red model only;
   `jsonschema` stays a test dependency (the `dev` extra in `red/pyproject.toml`), and no
   dependency or `requirements.lock` change is made [STD §10 locking]. This is sufficient
   because the parity tests prove the model rejects everything the schema rejects, CI
   validates the schema against the exact output of the model, and GRC validates every POST
   against the schema. It also keeps one fewer runtime package in the Red service.
5. **Order with the retry queue:**
   * **Before queuing** (and before the first send): the full guard runs, including D7
     check 1 (exact match against the run's secret store), while that store still exists.
   * **Before every send, including after a restart:** model re-validation (item 2), D7
     checks 2–5, the 0.0-score rule and the size cap run again. D7 check 1 is **not**
     required here: the run's secret store lives in memory for the run only [PLAN p.15], so
     after a restart it no longer exists.
   * This is safe because a finding reaches the disk queue only after passing check 1, so
     every queued entry has already been checked against the run's secrets, and the queue
     never stores secrets.
   * A queued finding is resent as the same bytes, so a resend is idempotent through
     `finding_id` (409 = delivered) [STD §1, §4].
6. **Size cap (Q3) [DEC]:** the serialized Finding (UTF-8 JSON bytes of the request body) must
   not exceed **1 MiB (1,048,576 bytes)**. The same limit is decided for GRC (Q3), so every
   finding that passes Red's guard fits GRC's limit. A realistic finding (at most 10 steps,
   `evidence.detail` ≤ 1000, one closed SARIF result) is far below this; the cap exists because
   the PoC step bodies, open objects under PoC v1.0, are otherwise the only unbounded part of
   the payload.

### API-03 response handling (Red client) [REC]

Red's client must handle each status code [STD §10 contract tests]. Every request carries
`X-Service-Token` [STD §4]; the POST timeout is 5 s [STD §4] [PLAN p.15]. Error responses use
the body `{"error": {"code", "message", "field"}}` [PLAN p.17]: Red tells `exercise_ended` and
`not_verified` apart from other 422s by `error.code`, and logs `error.field`. Red ignores
unknown fields in GRC responses [STD §2].

| Response | Meaning [STD §4] [PLAN p.17–18] | Red action |
|---|---|---|
| 201 | accepted; inherent risk updated | done; remove from queue |
| 409 | duplicate `finding_id`; the stored record is returned, no second risk change. Body decided in Q4 | compare `record` (without `received_at`) with the bytes Red sent. Equal: treat as delivered and remove from queue. Different: a `finding_id` collision; set aside and report it (should never happen with the ID reuse policy) |
| 422 `exercise_ended` | the exercise no longer accepts findings | do not retry; set aside for the operator |
| 422 `not_verified` | `verified` is not exactly `true` [STD §6.1] | do not retry; set aside with the error code; report it as a failure of Red's verified-only gate (the model's strict `verified` check should make this impossible) |
| 422 (other) | schema failure, an ID mismatch inside the payload, or `payload_too_large` (Q3); the failing field is named where there is one | do not retry (a Red bug); set aside with the error code and field name |
| 400 | bad JSON | do not retry (a Red bug); set aside |
| 401 / 403 | missing or bad token / caller not permitted | no immediate retry; keep queued; report a configuration error. The queued finding is resent on the next start, after the token or permission is fixed |
| 404 | unknown `asset_id` or `exercise_run_id` | do not retry; set aside for the operator |
| timeout, connection error, 5xx | peer slow or down | retry twice (1 s, then 3 s), then queue to disk and resend on the next start [STD §1] |
| any other status | not defined for API-03 | do not retry; set aside for the operator |

"Set aside" means the bytes are kept locally for inspection and never resent automatically.
The client itself is a later task (implementation step 8).

### D1: PoC replay result [DEC]

A Finding requires `poc.replay.status == "verified"` **and** `poc.replay.result == "vulnerable"`.
A verified PoC whose recorded outcome is `patched` or `inconclusive` does not prove a
vulnerability, so it is not a finding [SRS M04-03: 0% unverified findings].

* **Red:** enforced in the Finding model.
* **Shared schema (Q6) [DEC]:** `finding.schema.json` carries an `allOf` on `poc` requiring
  `replay.status` const `"verified"` and `replay.result` const `"vulnerable"`. JSON Schema
  can express this rule, so it belongs in the contract (the ADR-002 principle), and every
  consumer, including Blue reading API-03R items, gets the guarantee from the schema alone.
* **GRC (Q1) [DEC]:** enforced through the schema; no extra code needed.

The PoC contract itself is unchanged.

### D2: Timestamp meaning and ordering [DEC: option (a), Q5, 2026-12-12]

**What the sources say:**

| Field | Definition found | Source |
|---|---|---|
| `poc.created_at` | `ts`; no meaning stated | [STD §6.2, REC] |
| `poc.replay.verified_at` | `ts`; no meaning stated | [STD §6.2] [PLAN p.11] |
| `replay.status` | "whether the PoC was validated **at creation**" | [PLAN p.12] |
| `detected_at` (Finding) | `ts`; no meaning stated | [PLAN p.2] [STD §6.1] |
| PoC finality | "Its poc object is final at that moment [the POST]" | [STD §5] |
| Finding status | "nothing counts as a finding until it is verified" | [PLAN p.6] |

The approved examples all put verification first:

* [STD §6.1/§6.2] example: `verified_at` 10:29:40 < `created_at` 10:29:45 < `detected_at` 10:30:00.
* Shared fixtures (ADR-003): `poc_reflected_xss` verified 09:05:00, created 09:05:05;
  `poc_chain_idor` verified 09:12:30, created 09:12:35.

**Decided semantics (Q5) [DEC]:**

* `poc.replay.verified_at`: when the deterministic verifier finished and recorded its
  evidence.
* `poc.created_at`: when Red assembled the **final** PoC object, after verification. This is
  what "validated at creation" and "final at that moment" describe, and what every approved
  example shows.
* `detected_at`: when Red created the Finding record from the verified PoC, the moment the
  vulnerability counts as detected ("nothing counts as a finding until it is verified"). It
  is not the time of the first unverified hypothesis and not the time of the POST (a queued
  finding keeps its `detected_at`).

**Decided ordering (option (a)):** a Finding v1.0 enforces

* `poc.replay.verified_at ≤ poc.created_at ≤ detected_at`

This replaces the earlier interim option (c) (`verified_at ≤ detected_at` and
`created_at ≤ detected_at`), which it includes. Option (b) (`created_at ≤ verified_at`) stays
rejected because it contradicts the approved example and both fixtures.

**Why (a) is safe now:** it matches the approved Standards example and both shared PoC
fixtures, so no approved shared material changes; Red is the only producer of PoCs and will
set the timestamps in this order; and the earlier condition for adopting (a), team
confirmation of the semantics, is met by the team's delegation, with the formal record in the
`/shared/` approval.

**Where enforced:** the Finding model, and GRC (Q1). JSON Schema cannot compare two
timestamps, so the schema does not carry it; the schema `description` states the semantics.
The comparison uses the parsed UTC instants, so accepted fraction digits on input do not
change the result.

**Compatibility:** the rule applies inside a Finding only; the PoC contract's fields are
unchanged. The semantic sentences for `created_at` and `verified_at` are added to the
`poc_replay.schema.json` descriptions in the same `/shared/` change (a description-only
change; v1.0 stays v1.0) [STD §2 versioning]. Any later change to these semantics needs an
explicitly approved shared-contract update [STD §11].

### D3: SARIF as a closed object [DEC (Q2, revised 2026-12-12); complies with STD §2]

* **Decision:** the `sarif` log has **exactly the structure of the [STD §6.1] example**, and
  every object in it is closed (`additionalProperties: false`), as [STD §2] requires for all
  contract schemas. There is no exception to [STD §2].

  ```json
  { "version": "2.1.0",
    "runs": [ { "tool": { "driver": { "name": "red-team-agent", "version": "1.0.0" } },
                "results": [ { "ruleId": "CWE-639", "level": "warning",
                               "message": { "text": "<the finding's title>" } } ] } ] }
  ```

* **Rules:**

  | Path | Rule | Enforced by |
  |---|---|---|
  | `version` | const `"2.1.0"` | schema, model [STD §6.1] |
  | `runs` | exactly 1 item | schema, model [STD §6.1] |
  | `runs[0].tool.driver.name` | string, 1–100 characters | schema, model [REC] |
  | `runs[0].tool.driver.version` | `^\d+\.\d+\.\d+$` | schema, model [REC; STD example] |
  | `runs[0].results` | exactly 1 item | schema, model [STD §6.1] |
  | `results[0].ruleId` | CWE pattern, and equal to `cwe` | pattern in schema; equality in the model and GRC [STD §6.1] |
  | `results[0].level` | `none`, `note`, `warning` or `error` (the SARIF 2.1.0 values) | schema, model [REC; STD example] |
  | `results[0].message.text` | string, 1–200 characters | schema, model [REC] |
  | every object above | no other property | schema, model [STD §2] |

* **Red-internal rules** (Red model only; not contract rules, so GRC does not enforce them):
  `message.text` equals `title`, and `level` follows the D6 band of `cvss_score`. The SARIF
  builder produces both, so the rules only catch a broken builder or a later mutation.
* **Why closed is the best design for the platform (Q2, revised):**
  * Red is the **only producer** of SARIF, and its builder emits one fixed structure.
  * **No consumer needs extra SARIF properties:** GRC stores the log unchanged, and Blue never
    receives it, because API-03R items are sent "without sarif" [STD §4].
  * Closing it keeps the approved [STD §2] rule, keeps the whole payload bounded except the PoC
    bodies, and removes the extra safeguards an open object needed.
  * Any change to the SARIF structure becomes a `/shared/` schema change approved by all three
    members, which is exactly the governance [STD §11] intends for contracts.
  * A closed log with these fields is still a valid SARIF 2.1.0 document; the official OASIS
    schema check (Q10) still validates it.
* **Superseded:** the earlier Q2 answer (an open `sarif` object as a deviation from [STD §2])
  is withdrawn. The SARIF `properties` bag the earlier builder emitted is removed: it only
  duplicated top-level fields, and keeping it would have needed consistency rules.
* **Model:** `sarif` is a closed Pydantic model (`SarifLog` → `SarifRun` → `SarifTool` /
  `SarifResult` …). Field order matches the builder's key order, so the serialized bytes equal
  what the builder produced; `ruleId` keeps its SARIF name on the wire.
* **CI (Q10):** every exported SARIF document and `findings_sample.sarif` must validate against
  the official OASIS SARIF 2.1.0 JSON schema once the file is in the repo [PLAN p.18].
  Getting the file is a separate owner approval; it is not downloaded now.

### D4: CVSS score matches the vector [DEC]

* `cvss_score` must equal the CVSS 3.1 base score computed from `cvss_vector`, using the
  base equations and the `Roundup` function of the FIRST CVSS v3.1 Specification
  (§7.1 and Appendix A). The integer-arithmetic `Roundup` is required, because the naive
  float version gives wrong results for some vectors.
* **Comparison:** both values are compared at one decimal place using decimal arithmetic
  (`Decimal(str(cvss_score))` against the calculator's one-decimal result), never by float
  equality [REC].
* Implemented in Red with the standard library only (no package), in a Red-internal module.
* Tests: vectors with published scores from the FIRST CVSS v3.1 specification and its
  official examples document, transcribed with the source cited in the test file. Plus
  boundary cases: score 0.0 when impact ≤ 0, the 10.0 cap, and both Scope values. The two
  existing fixtures are consistent: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1 and
  `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5; the second is also the [STD] example.
* **Red:** enforced in the Finding model, and so in the export guard.
* **GRC (Q1) [DEC]:** GRC enforces the same rule **independently**, with its own calculator,
  returning 422 on a mismatch. To make the two implementations agree, the CVSS test vectors
  (vector, expected score, source) are published as a shared fixture in the same `/shared/`
  change, and both services test against it. [ASSUMPTION] GRC's calculator does not exist
  yet; until it does, Red's enforcement is the only check.
* The PoC contract is **not** changed. Through cross-field rule 2, any PoC inside a Finding
  must have a consistent score; a standalone PoC is not checked.

### D5: Chain steps [DEC]

* `order` runs 1..n in array order with no gaps or repeats.
* `poc_step_id` values are unique.
* Every `poc_step_id` exists in `poc.steps` [STD §6.1].
* The chain follows the PoC step order: the PoC indexes of the listed steps strictly
  increase.
* Not every PoC step has to appear (for example, a login step may be left out).
* `description` is 1–300 characters.

Sizes, patterns and lengths, including the `description` minimum of 1, go in the schema; the
rest in the model. GRC enforces the ordering, uniqueness and PoC-order rules (Q1); step
existence and the 300-character maximum are already [STD §6.1]. The SRS KPI "chain depth ≥ 2"
applies to the fixture set (at least one chained finding) [STD §10], not to every finding;
single-step findings are allowed [STD §6.1].

### D6: SARIF level and zero-impact findings [DEC]

`result.level` follows the CVSS 3.1 qualitative bands (specification §5):

| `cvss_score` | Band | SARIF `level` |
|---|---|---|
| 9.0–10.0 | Critical | `error` |
| 7.0–8.9 | High | `error` |
| 4.0–6.9 | Medium | `warning` |
| 0.1–3.9 | Low | `note` |
| 0.0 | None | `none` (not reached: Red does not export 0.0, see below) |

Red-internal: the SARIF builder sets the level, and the Red model checks it (D3). Not a
contract rule, and GRC still derives its own severity from `cvss_score` [STD §6.1].

**Zero-impact findings (Q8) [DEC]:** Red does **not** export a finding whose `cvss_score` is
0.0. Why: a 0.0 base score means no confidentiality, integrity or availability impact, so the
finding has no inherent risk for GRC to raise [PLAN p.16, M10-03], and SARIF would carry it at
level `none`. The rule is **Red-internal** (export guard): the shared schema keeps the
[STD §6.1] range 0.0–10.0 and GRC still accepts 0.0, so no approved standard is narrowed. Such
a result stays in Red's run record for the report, not in API-03.

### D7: Secret checks in the export guard [DEC]

Deterministic checks on every string in the serialized Finding, including the PoC and the
whole `sarif` object. All are Red-internal and fail the export with the JSON path of the
offending value (never the value itself). Check 1 runs before queuing; checks 2–5 run before
queuing and again before every send, including after a restart (export guard, item 5).

| # | Check | Why it is precise |
|---|---|---|
| 1 | **Exact-match against the run's secret store.** No value held in the store (response-derived secrets only; see "Secret store contents" below) appears as a substring (values shorter than 8 characters skipped) | Zero false positives: it only matches secrets Red received during the run [PLAN p.15] |
| 2 | **PoC sensitive headers** (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`) stay limited to `{{sN.name}}` placeholders (existing PoC v1.0 rule, re-checked on the final bytes) | Already the A2 rule [ADR-003] |
| 3 | **JWT format** in any string: three base64url segments, the first decoding to a JSON object with an `alg` field | The decode-and-check step removes look-alikes |
| 4 | **Credential-bearing text in free-text fields** (`title`, `evidence.detail`, chain descriptions, SARIF message text). Flagged only when one of these forms appears: (a) `Bearer` or `Basic` followed by a **credential-shaped value**: at least 16 characters, only characters allowed in an HTTP credential (`A–Z a–z 0–9 - . _ ~ + /`, optional trailing `=`), and containing at least one digit or one of `- . _ ~ + / =`; (b) `Authorization:` followed by such a value; (c) `Cookie:` or `Set-Cookie:` followed by a `name=value` pair | Common phrases such as "Basic authentication accepted" and "Bearer token reused across accounts" do not match, because the word after the scheme is short, letters only, or both |
| 5 | **Private key blocks**: `-----BEGIN … PRIVATE KEY-----` | Fixed marker |

**Secret store contents (check 1) [DEC, 2026-12-12]:**

* The run's secret store holds **response-derived secrets only**: values Red received from
  the target during the run, such as session tokens, JWTs, cookies, CSRF tokens and API keys
  [PLAN p.15].
* Red's own **synthetic lab login credentials** (the usernames and passwords Red sends in
  requests, for example in a PoC login step) are **never** added to the store, even if the
  target echoes them in a response.
* Why: a chained PoC carries those credentials in its login-step body by approved design
  [STD §6.2] [SRS A-01]. If they were in the store, check 1 would reject every finding
  whose PoC has a login step.
* The store cannot tell where a value came from, so whoever fills it (the code that
  extracts values from responses) applies this rule. The export guard enforces only what
  the store contains.

**Limitations (documented, accepted):**

* There is no entropy or "looks random" detection: UUIDs, hashes and IDs would produce
  unjustified false positives.
* Secrets that are encoded, split or transformed (base64 of a token, URL-encoded cookies)
  are caught only by check 1, and only if the transformed form was stored.
* Secrets in headers **other than the five sensitive names** (for example a custom session
  header) are caught only by check 1.
* Check 4 deliberately misses short or letters-only credential values after `Bearer`/`Basic`;
  check 1 covers real values Red handled.
* Check 4 can still flag a **hyphenated compound of 16 or more characters** after `Bearer` or
  `Basic` (for example "Basic access-control-bypass"). This remaining false positive is
  accepted: the export fails with the field's JSON path and the text is reworded.
* PoC login-step bodies carry **synthetic lab credentials by approved design** (the [STD]
  example contains a lab username and password). They are not flagged: checks 3–5 do not
  match them, and check 1 does not see them because they are never in the secret store
  (see "Secret store contents"). By [SRS A-01] they must never be real credentials.
* These checks complement gitleaks in CI [STD §7]; they do not replace it.

### D8: Generated contract models plus a Red validation layer [DEC (Q7, revised 2026-12-12); complies with STD §10]

[STD §10]: contract models are generated from `/shared/contracts/` with
datamodel-code-generator and committed, and CI fails on any difference; only
module-internal models may be hand-written. [STD §12] lists "Generate the contract models
instead of hand-writing them" as a Red change. The earlier interim decision (a hand-written
model until Gate 2) is **superseded**: the models are generated now, so D8 no longer departs
from [STD §10].

* **Package** `shared/contracts/models/` (distribution `security-platform-contracts`,
  import `platform_contracts`): one module per schema (`attack_surface_map_schema`,
  `poc_replay_schema`, `finding_schema`), generated by datamodel-code-generator **0.111.0**
  (pinned). The generated modules, `generate.py` and `generation.json` are part of the
  `/shared/` change.
* **Reproducible:** `generate.py` holds the only command line; `generation.json` holds the
  options, the class-name map and the expected class list. `generate.py --check` fails if
  the committed modules differ from a fresh generation; Red's test suite runs it, and CI
  can run the same command [STD §10].
* **Options that matter for the contract:**
  * `--generate-schema-validators`: without it the generated PoC `headers` model rejects
    every non-secret header (such as `Content-Type`);
  * `--type-overrides` for `Assertion.value`
    (`StrictBool | StrictInt | StrictFloat | StrictStr`): the schema's `number` alone gives
    `StrictFloat`, which writes the integer `1` back as `1.0`. With the override, `1`, `1.0`,
    `"6.1"` and `true` keep their JSON type exactly; regression tests prove it.
  * **Class names** are set explicitly by `generation.json` (`--model-name-map`), never by
    editing schema titles. The generator renames only the first class of a given name in
    one run and ignores schema-location keys for inline schemas, so `generate.py` runs it
    three times (ASM; PoC; PoC with Finding, keeping only the Finding module) and checks
    the resulting class list.
* **Red validation layer** [STD §10 internal models]: each Red contract class subclasses its
  generated class and adds no field, so the field set, order and constraints come from the
  generated code (tests check this). Red overrides only enums (Red `StrEnum`s with the same
  values), IDs (`UuidV4`), timestamps (`UtcTimestamp`, needed for D2), nested fields (so
  they hold the Red classes), PoC `headers` (the generated check plus the stricter Red
  rule) and Finding `poc` (Red `PocReplay`, A1). Every Red-only rule stays in this layer:
  the cross-field rules above, D1, D2, D4, D5, the D3 cross-checks, the PoC v1.0 rules of
  ADR-003, and the ASM cross-references. `PocCandidate` stays Red-internal and is not a
  subclass of the generated `PocReplay`.
* **What the generated models alone do not enforce** (the generator does not translate
  these schema rules; the Red layer does, and a consumer using only the generated models
  must also validate against the JSON Schema):
  * the PoC `if`/`then`/`else` rules (`auth.login_step` when required, control check
    passed ⇒ healthy, vulnerable/patched ⇒ control check passed, assertion `json_path` only
    for `json_path_value`) and the `not` rule on `..` in `evidence.artifact_ref`;
  * ASM optional arrays `endpoints[].params` and `forms[].fields` accept `null`.
  A test lists these cases and fails if the generator's behaviour changes.
* **Formal approval.** The generated models and the generator configuration are `/shared/`
  files, so they take effect only through the three-member `/shared/` approval
  [STD §10 merge rules, §11]. Until then they are local drafts and are not used for
  integration.

## Shared contract vs Red-internal

* **Shared** (`finding.schema.json`, fixtures `findings_sample.json` + `.sarif`, and the CVSS
  test-vector fixture of D4): the 16 fields and the rules that JSON Schema can express,
  including the D1 `allOf`. `$ref` to `poc_replay.schema.json` by its existing `$id`; the
  parity tests use the `referencing` registry already included with jsonschema 4.26 (a test
  dependency). The same `/shared/` change adds the D2 semantic sentences to the
  `poc_replay.schema.json` descriptions.
  * `findings_sample.sarif` is **identical in content** to the `sarif` field of the chained
    finding in `findings_sample.json` (equal after JSON parsing), and a parity test asserts
    it [STD §10] [REC].
  * The generated contract models and their generator configuration in
    `shared/contracts/models/` (D8).
* **Red-internal:** the CWE→STRIDE, CWE→MITRE and CVSS tables and the CVSS calculator (D4);
  the SARIF builder and level mapping (D6); the export guard, the 0.0-score rule, size cap and
  secret checks (D6, D7); the API-03 client with retry and an on-disk queue [STD §1];
  `PocCandidate`; the M04-03 pipeline.
* **GRC-owned:** API-03 responses (201, 409 with the Q4 body, 422 with the failing field, 422
  `exercise_ended`, 422 `payload_too_large`, 404 unknown asset or exercise) in `openapi.yaml`;
  the API-03R item (stored finding plus `received_at`, without `sarif`); storage.

## GRC validation

### Required of GRC by the approved Standards

GRC enforces these at API-03 under [STD §4, §6.1, §7]:

* the Finding schema: types, patterns, sizes, `additionalProperties: false` everywhere,
  including the `sarif` log (D3);
* `verified` is exactly `true` (422 `not_verified`);
* `poc.replay.status = "verified"`;
* cross-field rules 1–4 (IDs, vulnerability values, evidence, chain step existence);
* `sarif`: version `"2.1.0"`, one run, one result, `ruleId == cwe`;
* one-decimal `cvss_score` [STD §6.1];
* 404 for an unknown asset or exercise, 409 for a duplicate `finding_id`, 422
  `exercise_ended`.

Recommended for any Python validator (not a new rule, a correctness note): parse timestamps
as real dates, and reject trailing newlines in patterned strings, because Python's
`jsonschema` lets `$` match before a final `\n` [ADR-003 Consequences].

### Added for Finding v1.0 by this ADR (Q1–Q6) [DEC]

Decided under the team's delegation. These are validation rules on a contract that has not
been published yet, so they are part of v1.0 from the start (no field is added or renamed)
[STD §2 versioning]. They take effect at GRC through the three-member `/shared/` approval and
`openapi.yaml`. **[ASSUMPTION]** GRC has not implemented them yet; Red enforces all of them
itself regardless.

* **D1 (Q6):** `poc.replay.result = "vulnerable"`, carried by the schema `allOf`;
* **D2 (Q5):** `poc.replay.verified_at ≤ poc.created_at ≤ detected_at` (422);
* **D4:** `cvss_score` equals the CVSS 3.1 score computed from `cvss_vector`, with GRC's own
  calculator tested against the shared CVSS test-vector fixture (422);
* **D5:** chain `order` sequential, `poc_step_id` unique, chain order following PoC step order
  (422), and the `description` minimum of 1 (in the schema);
* **Q3:** request bodies over 1 MiB are rejected with 422 and `error.code`
  `payload_too_large`;
* **Q4:** the 409 body below.

### Q3: request-size limit [DEC]

GRC accepts API-03 request bodies up to **1 MiB (1,048,576 bytes)** and rejects larger ones
with **422** and `error.code: "payload_too_large"`. Why: the same number as Red's cap means no
finding that passes Red's guard can be refused for size, and the limit protects GRC's storage
and risk engine from oversized SARIF. **422 rather than 413:** [STD §4] lists the approved
status codes, and 413 is not among them; using 422 with a distinct `error.code` needs no
change to approved status codes. Adding 413 later would be an `openapi.yaml` change needing
all three approvals [STD §11]. **[ASSUMPTION]** GRC's framework enforces no such limit by
default, so Hamo implements it; until then only Red's cap applies.

### Q4: 409 body [DEC]

```json
{
  "finding_id": "<uuid>",
  "exercise_run_id": "<uuid>",
  "status": "duplicate",
  "inherent_risk_updated": false,
  "record": { "...": "the stored finding as GET /api/v1/findings/{finding_id} returns it, including sarif and received_at" }
}
```

Why: it satisfies both sources at once: the plan's "returns the existing record with
`status: duplicate`" and no second risk change [PLAN p.17–18], and the Standards' "the stored
record is returned" [STD §4]; it mirrors the 201 body's first fields, and it echoes
`exercise_run_id` as every response must [PLAN p.17]. It is not an error body, because a
duplicate is a successful idempotent outcome. Red compares `record` with what it sent (response
table). Hamo records the shape in `openapi.yaml`, which he owns [STD §11]. **[ASSUMPTION]** not
yet implemented at GRC.

## Instructor-facing interpretations (Q9, Q10) [DEC]

* **Q9: one JSON POST with embedded SARIF satisfies SRS M01-04.** M01-04 asks the endpoint to
  accept "standardized JSON and SARIF 2.1.0 payloads"; each API-03 request carries both, the
  structured JSON fields and a complete SARIF 2.1.0 log, and Red also produces the standalone
  `findings_sample.sarif` [STD §10]. This is the team's settled reading [PLAN p.16]
  [STD §6.1]. It is an interpretation, **not an instructor confirmation**; it is raised with
  the instructor at the next review as information, and it blocks nothing.
* **Q10: the reference SARIF schema is the OASIS SARIF 2.1.0 JSON schema** published with the
  OASIS Standard (`sarif-schema-2.1.0.json`). SARIF 2.1.0 is an OASIS Standard, so its own
  published schema is the authoritative check [PLAN p.18]. The file is added to the repo with
  its source URL and SHA-256 recorded, after the owner approves the download; it is a draft-07
  schema and is validated with a draft-07 validator in CI. No instructor input is needed.

## Formal approval and remaining assumptions

No technical question is open. What remains is the record and implementation, not a choice:

1. **Three-member `/shared/` approval** [STD §10 merge rules, §11] of the pull request that adds
   `finding.schema.json`, the Finding fixtures, the CVSS test-vector fixture and the D2
   description sentences in `poc_replay.schema.json`. This formally records D1/Q6, D2/Q5,
   D3/Q2 (closed `sarif`, compliant with [STD §2]), D4, D5, D8/Q7 (generated models in
   `shared/contracts/models/`, compliant with [STD §10]) and the Q1 rule additions.
2. **Hamo's `openapi.yaml` update** for the Q3 limit and error code and the Q4 409 body
   [STD §11].
3. **[ASSUMPTION] GRC implementation** of everything in "Added for Finding v1.0" does not
   exist yet. Red's own enforcement covers all of it in the meantime.
4. **Owner approvals (Ahmed):** downloading the OASIS SARIF schema (Q10); the dependency
   lock file (`requirements.lock`, pip-tools).
5. **Instructor (information only):** the Q9 interpretation, at the next review.

The Shared Technical Standards text itself is not edited by this ADR.

## Conflicts and ambiguities recorded

* **SRS M01-04** "JSON and SARIF payloads" vs one JSON POST with a `sarif` field: resolved by
  [PLAN p.16] and [STD §6.1]; interpretation recorded in Q9.
* **PLAN p.15** `TOKEN_FROM_S1` placeholder: superseded by [STD §6.2] and ADR-003.
* **409 body:** the plan and the Standards differed in wording; resolved by Q4, which satisfies
  both.
* **Timestamps:** the sources defined no meaning; resolved by D2/Q5 consistently with the
  approved example and fixtures.
* No decision departs from an approved Standards rule. D3 no longer departs from [STD §2]
  (the `sarif` log is closed, Q2 revised), and D8 no longer departs from [STD §10] (the
  models are generated, Q7 revised).
* **Generator limits:** the generated models do not translate the schema's
  `if`/`then`/`else` and `not` rules, and make two optional ASM arrays nullable (D8). The
  JSON Schema remains the contract; the Red layer enforces those rules.
* No rule links `title` to `poc.vulnerability.name`, or chain MITRE IDs to the top-level
  one. Left unconstrained.

## Consequences

* The Finding contract is closed everywhere, including the `sarif` log [STD §2].
* An unverified, non-vulnerable, zero-impact, score-inconsistent or wrongly timed PoC cannot
  reach API-03 through Red's export path. GRC already rejects unverified ones under [STD], and
  the schema carries D1 for every consumer.
* Adding D4 means Red must ship a correct CVSS calculator; a bug there would block exports,
  which fails safe. GRC needs its own calculator, kept in step by the shared test vectors.
* Blue is not affected: Blue reads stored findings through API-03R and replays `poc`; no
  decision here adds work for Blue, and the D1 `allOf` gives Blue a schema-level guarantee
  that every PoC it replays was verified as vulnerable.
* A `/shared/` change (schema and fixtures) needs all three approvals before it is merged.

## Implementation status (2026-12-12)

All items below are **uncommitted local drafts**. Steps 1 and 2 are not complete: the ADR is
still Proposed, and the team and instructor have not yet been informed. Verified with the
full Red suite: 1,316 tests pass on Python 3.12 and 3.11; ruff clean.

**Proposed shared contract (drafts for the `/shared/` pull request; not approved, not in
effect):**

| Step | File | Carries |
|---|---|---|
| 3 | `shared/contracts/schemas/finding.schema.json` (new) | 16 fields; D1 `allOf`; D3 closed `sarif` (STD §6.1 structure); D2 `detected_at` description; "DRAFT" in title and description |
| 3 | `shared/contracts/schemas/poc_replay.schema.json` (2 description sentences) | D2 semantics of `created_at` and `verified_at`; no rule changed |
| 6 | `shared/fixtures/red/findings_sample.json`, `findings_sample.sarif` (new) | one chained finding built from `poc_chain_idor`; `.sarif` equals the embedded log |
| 6 | `shared/fixtures/red/cvss31_vectors.json` (new) | D4 test vectors for Red's and GRC's calculators: FIRST examples 3–23 and the two PoC vectors |
| D8 | `shared/contracts/models/` (new): `pyproject.toml`, `generate.py`, `generation.json`, `platform_contracts/` (`__init__.py` and the three generated modules) | generated ASM, PoC and Finding models (datamodel-code-generator 0.111.0); explicit class names; `Assertion.value` type override; `--check` mode |

**Local Red implementation (Red-internal; not a contract):**

| Step | File | Carries |
|---|---|---|
| 4 | `models/cvss31.py` (committed in the baseline) | D4 calculator |
| 5 | `models/finding.py` (local draft, D8) | built on the generated Finding models; strict `verified`; `poc: PocReplay`; D1; cross-field rules 1–4; D2 (a); D4; D5; D3 `sarif` cross-checks |
| D8 | `models/poc.py`, `models/asm.py` (committed in the baseline; rebuilt locally) | the same Red rules as before, now on the generated PoC and ASM models |
| D8 | `pyproject.toml` (generator pinned in `dev`), `requirements-local.txt` (editable install of the models package by path) | development setup |
| 7 | `reporting/sarif.py` | D6 levels; builds the closed `sarif` log (STD §6.1 structure) from the verified PoC and the title, deterministically; reproduces the shared fixture exactly |
| 7 | `reporting/export_guard.py` | serialize once; model re-validation; 0.0 rule (Q8); 1 MiB cap (Q3); D7 checks; queue order (`prepare_for_queue` / `check_before_send`) |
| 5–7 | `tests/unit/test_finding_model.py`, `test_sarif_builder.py`, `test_export_guard.py`, `tests/contract/test_finding_schema_parity.py` | model rules, break catalogue rejected by schema and model, model-only rules, fixture equality, `model_construct` scan |
| D8 | `tests/contract/test_generated_models.py` | generated modules up to date; Red classes subclass them and add no field; enum values; exact JSON of assertion values; every break catalogue against the generated models, with the generator gaps listed |

**Implementation notes [IMPL, Red-internal, pending Ahmed's review].** These details are not
spelled out above. None changes a decision or a shared rule; each is recorded here so that it
is not adopted silently:

1. **D7 check 2** is applied by the model re-validation (the PoC v1.0 header rule). A failure
   is reported with the code `invalid_finding` and the JSON path, not a separate secret code.
2. **D7 check 4:** a sentence-final period is not counted as part of the credential-shaped
   value, so "… Bearer abcdefghijklmnopq." is not flagged. Otherwise as specified.
3. **D7 "every string"** includes object keys (relevant in the PoC step bodies, the only open
   objects). When a
   key itself matches, the reported path ends in `[<key>]`, so the key never appears in the
   error.
4. **D7 check 4 fields** also include `poc.evidence.detail`, which equals `evidence.detail`
   (cross-field rule 3), so the result is the same.
5. **Export guard performance:** the JWT scan runs in linear time, because a naive pattern
   took quadratic time on long strings up to the 1 MiB cap. Tests at exactly 1 MiB guard
   against regression.
6. **D4 tests:** FIRST examples 1, 2 and 24–31 were not transcribed. Instead, all 2,592 base
   vectors are compared with a transliteration of FIRST's reference calculator
   (`cvsscalc31.js`). The specification §5 severity bands were taken from a summary, not
   read verbatim.

**Not implemented yet:**

* Finding assembly from a verified PoC: the CWE→STRIDE and CWE→MITRE tables, `finding_id`
  creation and the ID reuse policy.
* The API-03 client, the response table, the retry and the on-disk queue (step 8; blocked
  until the three-member `/shared/` approval).
* The OASIS SARIF 2.1.0 schema file and CI check (Q10; needs the owner's download approval).
* Everything on GRC's side ([ASSUMPTION] above), and Hamo's `openapi.yaml` items Q3 and Q4.

## Implementation sequence (each step stops for review)

**Approval gates.** Steps 3, 5 and 6 produce **drafts only** until the three-member `/shared/`
approval [STD §11] (item 1 of "Formal approval and remaining assumptions"):

* Nothing in `/shared/` (schemas, fixtures, the CVSS test-vector fixture) is finalised or
  committed before that approval.
* Step 5 produces only a **local draft** of `finding.py` (built on the generated models
  since the D8 revision). Its generated base models are `/shared/` files, approved only
  through the same three-member `/shared/` approval. Until then the draft is not an approved
  final implementation and is not used for integration.

**Contingencies** [REC], used only if the `/shared/` review rejects a delegated decision:

* **D1 `allOf` rejected:** `poc.replay.result = "vulnerable"` stays a Red model rule only. The
  shared schema keeps just the [STD §6.1] `status = "verified"` requirement.

Steps:

1. Final review and acceptance of this ADR (all decisions resolved).
2. Inform the team and the instructor: send this ADR to Youssef and Hamo (the delegated
   decisions, and Hamo's `openapi.yaml` items Q3 and Q4), and note the Q9 interpretation for
   the instructor's next review.
3. **Draft** `finding.schema.json` (with the D1 `allOf`, the closed D3 `sarif` and the D2
   description), the D2 description sentences for `poc_replay.schema.json`, and the
   schema-only break catalogue; open the `/shared/` pull request. Finalised only after the
   three-member approval.
4. Red-internal CVSS 3.1 calculator with official test vectors (D4). May proceed: no shared
   file is finalised and no approval is pending for Red-internal code.
5. **Local draft** of the `finding.py` model and unit tests (on the generated models, D8): strict
   `verified`, D1, candidate rejection at Finding level, cross-field rules, D2 option (a), D5,
   the `model_construct` scan. Not an approved final implementation and not used for
   integration until the three-member `/shared/` approval.
6. **Draft** fixtures `findings_sample.json` and `.sarif` (one chained finding built from
   `poc_chain_idor`) and the CVSS test-vector fixture; parity tests (including the `.sarif`
   equality) and break mutations. Not finalised or committed in `/shared/` before approval.
7. SARIF builder (D6) and export guard (D7, the 0.0-score rule, the 1 MiB cap, queue order),
   without network access. May proceed as Red-internal work.
8. Later, each with its own approval: the OASIS SARIF schema file and CI check (Q10), the
   API-03 client against a mock (response table above, including the Q4 comparison; only
   after the `/shared/` approval, because it uses `finding.py`), the dependency lock file.
