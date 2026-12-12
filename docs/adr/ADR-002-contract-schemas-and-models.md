# ADR-002: Hand-written JSON Schemas + Pydantic models, kept in sync by parity tests

**Status:** Proposed for the team schema freeze (DEP-01) · **Date:** 2026-12-11 · **Owner:** Ahmed Tamer

> **Update 2026-12-12:** the PoC schema is now v1.0 (ADR-003). Shared Technical Standards
> v1.0 s.10 makes generated contract models the target. That migration is a separate task;
> until then this ADR describes the current handwritten models.

## Context

The plan asks for frozen JSON Schemas in `/shared/contracts` and "Pydantic models
generated from the shared schemas". Red's two contracts (Attack Surface Map, PoC Replay)
carry rules a JSON Schema cannot express: step ordering, placeholder sources, and pairing
evidence types with verifiers.

## Decision

* The **JSON Schema is the cross-team contract**. Blue and GRC validate against it directly.
* Red's **Pydantic models are hand-written**, mirror the schema field-for-field, and add the
  cross-reference rules.
* **Parity tests** (`red/tests/contract/test_schema_parity.py`) enforce that the two agree:
  every fixture passes both, every model output passes the schema, and a catalogue of broken
  documents is rejected by both.
* Pydantic primitives are **strict** (no `"6.1"` → `6.1` coercion), so the model is never
  more permissive than the schema.

## Alternatives considered

* *Generate models with `datamodel-code-generator`.* Generated code cannot carry the
  cross-field validators. Hand-editing generated files is then overwritten on the next
  regeneration. It also adds a build step and code that is harder to explain line by line
  in the oral exam.
* *Generate the schema from Pydantic (`model_json_schema()`).* That would make Red's Python
  code the source of truth for a contract Blue and GRC own jointly, and the output is hard to
  review in a PR.

## Consequences

* A schema change needs a matching model change. The parity tests fail until both are
  updated, which is the intended effect.
* Portability constraints for the schemas: ECMA-262-compatible regexes only (no `(?i)`
  inline flags), and no `multipleOf` on decimals.
