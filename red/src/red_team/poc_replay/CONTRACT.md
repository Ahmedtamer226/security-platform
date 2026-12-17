# `poc_replay` — the Red→Blue replay contract (proposal)

This is Red's proposal for the shared PoC-replay surface the plan assigns to
`/shared/poc_replay/`. It is a prototype **inside `red/`**: nothing is written to
`shared/` until the team approves this contract. The module adds no logic — it re-exports
Red's existing, already-relocatable replay core (`red_team.verification`) — so adopting it
means *moving* a package, not reimplementing one.

## What Blue imports

```python
from red_team.poc_replay import PocReplay, plan_replay, replay, ReplayOutcome, Reason

plan_replay(poc)  # validate the PoC's shape; raises ReplayPlanError
outcome = replay(poc, guard=guard, transport=transport)  # run it, get a verdict
outcome.result  # "vulnerable" | "patched" | "inconclusive"  (STD s.5)
outcome.reason  # a structured Reason code explaining the verdict
```

The exported surface (and nothing more):

| Name | Kind | For |
|---|---|---|
| `PocReplay` | model | the typed PoC Blue receives (the same object embedded in a Finding) |
| `plan_replay` | fn | validate a PoC before any request is issued |
| `replay` | fn | run the PoC through the scoped client → `ReplayOutcome` |
| `ReplayOutcome`, `Reason` | model / enum | the structured result and its reason codes |
| `poc_digest` | fn | bind an outcome to the exact PoC bytes it was produced from |
| `EvidenceProbe`, `NoEvidenceProbe`, `Observation`, `ResponseView` | probe API | for a caller that supplies its own evidence probe |
| `ReplayPlanError` | exception | a PoC that cannot be planned |

Deliberately **not** exported: the promotion gate (`promote`), assertion internals,
placeholder/JSONPath helpers. Those are Red-internal and not part of the replay contract.

## Guarantees

- **No duplicated logic.** Every symbol is the identical object from `red_team.verification`;
  there is one implementation. A test asserts the facade and the core export the same objects.
- **Relocatable unchanged.** The core depends only on `red_team.models`, `red_team.scope` and
  `SecretStore` — not on `recon` or `orchestrator`. Moving it to `shared/poc_replay/` is a
  rename of imports, no code change.
- **Offline only (R1).** `replay` requires an `httpx.MockTransport`; it cannot reach a real
  network. Wiring a live transport is a separately approved step.

## Proposed move (pending team approval, do not do yet)

1. `git mv red/src/red_team/verification shared/poc_replay` (the core), keeping its public API.
2. Red and Blue both import `from poc_replay import …`; this facade becomes the package's
   `__init__` or is dropped.
3. No behavioural change: the same tests cover it.

Until then this lives only in `red/`, and `shared/` is untouched.
