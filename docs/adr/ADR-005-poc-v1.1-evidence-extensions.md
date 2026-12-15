# ADR-005: PoC v1.1 evidence extensions for web and API detections

**Status:** Proposed (2026-12-14, extended 2026-12-15) — awaiting Red + Blue + GRC approval · **Owner:** Ahmed Tamer (Red)

> This is a **proposal for a shared-contract change**, to be reviewed alongside
> `shared/contracts-v1`. It does **not** change the live PoC v1.0 schema. Per STD §11,
> any `/shared` change needs approval from all three members; nothing here is applied
> until that approval. Until then the affected detections ship as flagged, non-exported
> `WebWeakness` / `ApiWeakness` records (see "Interim behaviour").

## Context

Two engines reach the same wall: real, detectable vulnerabilities that PoC v1.0 cannot
express as a verifiable replay.

SRS **M02-02** requires XSS, **SQLi (error, boolean, time-based)**, SSRF, session
fixation/hijacking, **CORS misconfiguration** and **clickjacking**. The offline slice
(commit `937e99e`) detects reflected XSS, error-based SQLi, CORS and clickjacking. SRS
**M02-05** requires BOLA, **weak JWT/bearer validation** and **exposed debug endpoints**
(commit `d9accf7`).

The pieces that fit the contract cleanly already ship as verifiable findings: reflected XSS
(`dom_execution` via the `playwright` probe, M04-02) and BOLA (`cross_account` via
`two_account`, reusing the M02-03 object-access detection). The remaining **five** do not,
and v1.0 gives no way to express them without mislabelling. Three distinct gaps:

1. **No matching `EvidenceType` for a deterministic response-body signature.** The non-probe
   evidence kinds are `cross_account`, `state_change` and `prompt_leak`. None describes a
   database-error leak (error-based SQLi, whose proof is a DB error string in the body — not
   the *blind* `timing_diff`/`response_diff` path), an **authentication bypass** (a forged
   JWT accepted where a valid session is required), or **information disclosure** (a debug
   surface answering unauthenticated).
2. **No `header` assertion subject.** `AssertionSubject` is `status | body_contains |
   json_path_value | evidence_observed | elapsed_ms`. CORS and clickjacking are facts about
   **response headers** (`Access-Control-Allow-Origin` / `-Credentials`, `X-Frame-Options`,
   CSP `frame-ancestors`), which no current subject can test.
3. **No way to carry an attacker-minted credential in a step.** A PoC `Authorization` (or
   `Cookie`) header must be a `{{<step>.<name>}}` placeholder extracted from a prior login
   response. A forged token (`alg:none`, a tampered claim) is minted by the attacker, not
   extracted — so a weak-JWT attack cannot be written as a v1.0 PoC at all, independent of
   gap 1.

Rather than force these into `state_change` or smuggle header/credential facts into
`body_contains`, Red is raising the gaps for one contract decision.

## Decision requested

Extend the shared PoC contract to **v1.1** (backward compatible: all v1.0 PoCs stay valid;
new enum values are additive). Four changes.

### 1. `error_based` evidence type + `response_signature` verifier (error-based SQLi)

Add to `EvidenceType`: `error_based`. Add to `Verifier`: `response_signature`. Extend the
`EVIDENCE_VERIFIER` table: `error_based → response_signature`.

`response_signature` is a **deterministic, response-only** verifier (no out-of-band probe,
like `two_account` / `state_check`): the proof is the PoC's own success assertion matching
a known error signature in the response body. A PoC of this kind would carry a success
assertion `{subject: body_contains, op: contains, value: "<db error substring>"}` on the
injection step, and a failure assertion on the benign step. The replay library verifies it
from the recorded responses; no new probe is needed.

- Example success: step `s2` `body_contains contains "You have an error in your SQL syntax"`.
- CWE-89, MITRE T1190; `vulnerability.category = web`.

### 2. A way to assert on response headers (CORS, clickjacking)

Two options; Red's recommendation is **2a**.

- **2a (recommended): a `response_header` assertion subject.** Add to `AssertionSubject`:
  `response_header`. When used, a new optional `Assertion.header_name` field names the
  header (lowercased); `op` + `value` test its value (`eq`, `contains`, `not_contains`),
  and `op present/absent` could test existence. Pair with a new `header_exposure` evidence
  type and a `response_signature` (or dedicated `header_check`) verifier. This keeps CORS
  and clickjacking as first-class, response-only verifiable findings.
  - CORS: assert `access-control-allow-origin` equals the probe origin **and**
    `access-control-allow-credentials` contains `true`. CWE-942.
  - Clickjacking: assert `x-frame-options` absent **and** CSP has no `frame-ancestors`.
    CWE-1021.
- **2b (minimal): a `header_exposure` evidence type only**, verified by a probe-style
  check that reads the headers it recorded. Avoids touching `AssertionSubject` but needs a
  verifier that inspects headers, which is effectively a probe and less transparent than an
  assertion.

### 3. `auth_bypass` evidence type — and attacker-minted credentials (weak JWT/bearer)

Add to `EvidenceType`: `auth_bypass`. Add to `Verifier`: `response_signature` (shared with
§1) or a dedicated `auth_check`; `EVIDENCE_VERIFIER`: `auth_bypass → <chosen>`. The proof is
response-only and deterministic: the forged-token step returns an authenticated success
(e.g. `status eq 200` plus a `json_path_value` for the victim's identity) while a control
step with a malformed/absent token returns `401/403`. CWE-287/CWE-345; MITRE T1550.

This needs **gap 3** resolved too, or the forged token has nowhere to live. Options:

- **3a (recommended): a per-step `forged_credentials` field** (an explicit, non-extracted
  header value a step may set), permitted **only** for steps whose evidence type is
  `auth_bypass`, and **only** against an allowlisted scope host — so the "literal credential
  in a header" rule is relaxed exactly where the attack *is* minting a credential, and
  nowhere else. The value is a synthetic lab token; the replay library still runs the full
  scope guard before sending.
- **3b: keep the placeholder rule** and accept that weak-JWT stays a flagged detection only.
  Red's view: 3b leaves a required SRS M02-05 class permanently unverifiable, so 3a is
  preferred despite being the only non-additive change here (it loosens a validation rule,
  guarded by the `auth_bypass` type + scope allowlist).

### 4. `info_disclosure` evidence type (exposed debug endpoints)

Add to `EvidenceType`: `info_disclosure`, verified by `response_signature` (§1). The proof
is response-only: an unauthenticated request returns `status eq 200` plus a
`body_contains` of a diagnostic marker (e.g. `"systemProperties"`, an introspection schema,
`"DEBUG = True"`), while a control confirms the surface is not meant to be public. CWE-215;
MITRE T1592. Fully additive (no credential or header-subject change needed).

### Schema/representation impact (for the `/shared` PR)

- `shared/contracts/schemas/poc_replay.schema.json`: add the new `EvidenceType` members
  (`error_based`, `header_exposure`, `auth_bypass`, `info_disclosure`), the new `Verifier`
  member(s) (`response_signature`, optional `header_check`/`auth_check`), the
  `response_header` `AssertionSubject` + optional `header_name` (option 2a), the optional
  per-step `forged_credentials` (option 3a), and the extended `EVIDENCE_VERIFIER` mapping.
  All additive **except** 3a, which relaxes the sensitive-header placeholder rule for
  `auth_bypass` steps only.
- `red/src/red_team/models/poc.py`: mirror the enum/field additions; extend the
  `json_path`-style cross-field validators so `header_name` is required for the
  `response_header` subject (and null otherwise), and `forged_credentials` is accepted only
  on an `auth_bypass` step against an allowlisted host.
- Blue (M07-04 replay) and GRC (M01-04 ingestion) must accept the new enum values. The
  additive parts leave existing fixtures and findings unaffected; the 3a rule change needs a
  Blue replay-side review because it widens what a valid PoC may send.

## Interim behaviour (in effect now, until approval)

- **M02-02** records error-based SQLi, CORS and clickjacking as `WebWeakness`
  (`red/src/red_team/orchestrator/web_session.py`).
- **M02-05** records weak-JWT and exposed-debug as `ApiWeakness`
  (`red/src/red_team/orchestrator/api_mobile.py`).

Neither is a `PocCandidate`; neither enters the R1 verify-then-promote gate; neither is
exported. Both engines' `discover()` yield only gate-verified candidates (XSS; BOLA). This
keeps the anti-hallucination guarantee (M04-03) intact while the taxonomy question is open.

## Consequences

- **If approved:** all five classes become verifiable, exportable findings; each engine maps
  its `WebWeakness`/`ApiWeakness` records to v1.1 `PocCandidate`s. No v1.0 PoC changes
  meaning (except that 3a widens what an `auth_bypass` step may carry).
- **If declined / changed:** the detections remain flagged triage output, and Red documents
  that M02-02's SQLi-error/CORS/clickjacking and M02-05's weak-JWT/debug coverage is
  detection-only under PoC v1.0.

## Open questions for the team

- Option **2a** (`response_header` subject) vs **2b** (header evidence type only)?
- Option **3a** (relax the credential rule for `auth_bypass` steps, so weak-JWT is
  verifiable) vs **3b** (keep weak-JWT detection-only)? This is the one non-additive choice.
- Is `error_based` the right granularity, or should error- and boolean-based SQLi share one
  deterministic `response_signature` verifier with a `timing_diff` sibling for time-based?
- Should `response_signature` back all four response-only types (§1, §3, §4) or should
  `auth_bypass` / `header_exposure` get dedicated verifiers for clearer provenance?
- GRC (Hamo): does the API-03 ingestion schema enum-validate `evidence.type` / `verifier`
  strictly (so it must be bumped in lockstep), or does it accept unknown members?
