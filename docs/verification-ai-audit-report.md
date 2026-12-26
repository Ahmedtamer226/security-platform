# Verification & AI/LLM Audit Report — Blue, GRC, Shared Contracts, Full-System LLM

**Date:** 2026-12-25. **Phase:** verification & audit only — **no application code, Docker config, dependencies, prompts, or the committed SRS matrix were modified; no commits were created.** Status words use the SRS vocabulary: *Implemented / Integrated / Verified / Partial / Not implemented / Not verified*. "Verified" below means **a test suite was executed-passing and/or live inference was observed in this audit**.

---

## Part A — Environment inspection

| Subsystem | Environment | Notes |
|-----------|-------------|-------|
| Red (418) | `red/.venv` (py3.12.10, pytest 9.2) | ran earlier this session: **2941 passed, 1 skipped** |
| Blue (411) | `blue/.venv` (py3.12.10, pytest 9.2.0) | runs directly; testpaths=tests, `-ra --strict-markers` |
| GRC (419) | **`grc` Docker container** — no local venv; tests use **SQLite + FastAPI TestClient in-process** (no external DB) | container had app deps but not pytest; conftest: `GRC_DATABASE_URL=sqlite`, `FIXTURES_DIR=repo/shared/fixtures` |
| Ollama | `secplat-ollama-1`, `ollama/ollama:0.40.25`, **healthy**, serving `:11434` (core network) | models: `qwen2.5:3b-instruct-q4_K_M` (1.9 GB), `nomic-embed-text:v1.5` (274 MB) |

**GRC runner setup (ephemeral, no Docker/dep-file change):** installed the project's own declared dev runner `pytest==8.4.2 pytest-cov==6.3.0` into the container's writable `/tmp/pylibs` (rootfs is read-only; `/root/.local` and `/app` are not writable). Test layout streamed via `tar` over `docker exec` stdin into `/tmp` (`docker cp` is blocked by the read-only rootfs) so paths matched conftest: `/tmp/grc/tests`, `/tmp/shared/fixtures`. `app` imported from `/app` via `PYTHONPATH`.

---

## Part B — Test execution results (exact)

### Blue (411)
```
CMD: blue/.venv/Scripts/python.exe -m pytest tests -p no:cacheprovider
EXIT: 0   →   81 passed, 0 failed, 0 skipped, 1 warning   (175.52s)
```
| File | Passed | Maps to |
|------|--------|---------|
| contract/test_contracts.py | 5 | M05-04 schema, M01-05 incident contract |
| unit/test_api.py | 1 | Blue API |
| unit/test_collectors.py | 11 | M05-01/02/03 |
| unit/test_detection.py | 18 | M06-01/02/03 |
| unit/test_retest_and_kpi.py | 12 | M07-04 |
| unit/test_service_and_integration.py | 13 | M06-04/05, service wiring |
| unit/test_soar.py | 21 | M07-01/02/03 |

*Warning:* `StarletteDeprecationWarning` (httpx/testclient) — **infrastructure/library deprecation, not a defect.**

### GRC (419)
```
CMD (in grc container): cd /tmp/grc && PYTHONPATH=/app:/tmp/pylibs python -m pytest tests -p no:cacheprovider -rs
EXIT: 0   →   223 passed, 0 failed, 0 skipped, 19 warnings   (35.99s)
```
*Warnings:* all 19 are **PuLP deprecations** (`LpVariable(...)` constructor, `PULP_CBC_CMD`) from `test_api_phase456.py` / `test_phase456_pure.py`. **Not defects** — they confirm M11-02 is a **real ILP** (PuLP + CBC solver; `test_pulp_matches_exhaustive` checks the ILP against brute force).

### Shared-contract & cross-system integration (verbose subset)
```
CMD: python -m pytest tests/test_contract_red.py tests/test_contract_validation.py tests/test_integration_loop.py -v
EXIT: 0   →   30 passed (1.88s)
```
Key node names (all PASSED):
- `test_contract_red.py::test_grc_accepts_red_fixture_findings[findings_sample.json]` — GRC ingests Red's **actual fixture findings** (cross-system contract).
- `test_contract_validation.py::test_poc_must_be_verified`, `::test_unverified_finding_fails_schema`, `::test_string_true_is_not_verified` — **verified-only enforced at the GRC boundary** (anti-hallucination cross-check, M01-04/M04-03).
- `test_contract_validation.py::test_chain_steps_contiguous_and_reference_poc_steps` — **M03-03 chain contract** validated at GRC.
- `test_contract_validation.py::test_live_secret_in_authorization_header_rejected` — secret redaction contract.
- `test_integration_loop.py::test_closed_loop_single_exercise` — **the GRC→Red→Blue→GRC closed loop** (integration proof, Rubric Dim. 3).

---

## Part C — M09-02 / M09-03 / M09-04 deep-dive

Read `grc/app/modules/compliance/service.py` (787 lines) + `rules.py`. All three have substantive code **and** passing tests — not stubs.

| ID | Finding | Verdict |
|----|---------|---------|
| **M09-02** Explainable mapping rationale | `candidates()` uses cosine only to *suggest* where to look (`note`: "Similarity only suggests… record a classification, rationale and evidence; a reviewer must approve it."). Classification requires human `rationale` + `evidence` + second-person review. Tests: `test_mapping_without_evidence_or_rationale_is_rejected`, `test_short_rationale_and_same_framework_rejected`, `test_mapping_review_needs_a_second_person`. **Rationale is NOT cosine-only.** | **Verified** |
| **M09-03** Gap & drift analyzer | `gap_analysis()` reports gaps + coverage `(implemented + 0.5×partial)/applicable` + reuse hints. **Drift is real & cross-system:** `_finding_fixed()` — "A Red finding stops contradicting a control once Blue retests it as patched"; `set_status()` counts open findings and `rules.status_errors` blocks marking a control compliant while an open Red finding contradicts it. Tests: `test_status_needs_evidence_and_gap_calculation`, `test_gap_summary`, `test_budget_gap_is_reported_not_hidden`. | **Verified** |
| **M09-04** Traceability graph | `traceability()` builds clause→control→policy→live Red/Blue evidence→risk with real nodes/edges, document citations (page anchors), policy-version references, risk linkage; authorization filter honored. Test: `test_traceability_clause_control_policy_evidence_risk`. | **Verified** |

---

## Part D — Requirements that can legitimately move to **Verified**

With suites executed-passing this audit (evidence the committed matrix lacked):

- **Blue:** M05-01, M05-02, M05-03, M05-04, M06-01, M06-02, M06-03, M06-04, M06-05, M07-01, M07-02, M07-03, M07-04 → **Verified**.
- **GRC:** M08-01, M08-02, M08-03, M08-04, M09-01, **M09-02, M09-03, M09-04** (from *Not verified*), M10-01, M10-03, M10-04, M11-01, M11-02, M11-03, M12-01, M12-02, M12-03, M12-04 → **Verified**.
- **Cross-system:** M01-04, M01-05 → **Integrated + Verified** (`test_grc_accepts_red_fixture_findings`, `test_closed_loop_single_exercise`).
- **M10-02** (SPOF/STRIDE): **Verified as implemented**, but see AI note below — it is deterministic, not LLM-assisted.

> The committed `docs/srs-compliance-matrix.md` is **unchanged** (per constraint). The upgrades above are recorded here for a future, approved matrix update.

---

## Part E — Full-System AI / LLM Audit

### E.1 AI/LLM component inventory & traceability matrix

| SRS ID | Subsystem | AI/LLM component | Implementation | Runtime integration | Test evidence | Status | Gap |
|--------|-----------|------------------|----------------|---------------------|---------------|--------|-----|
| M02-01 / M03-03 | Red | **A-03 advisory planner** (reorders hypotheses) | `orchestrator/planner.py` → Ollama `/api/generate`, `qwen2.5:3b`(offline default)/`OLLAMA_CHAT_MODEL`(env) | `campaign.py:130 planner.order()`; `cli.py:561-562` reads `OLLAMA_BASE_URL/CHAT_MODEL`; `run_api.py` | Red suite (MockTransport); **live `/api/generate` call this audit** | **Verified** (raw path) | lab scripts use `planner=None`; no automated **live-Ollama** app-path test |
| M04-03 | Red | **Anti-hallucination gate** (deterministic counter to AI) | `verification` replay/promote, `reporting/export_guard.py` | always-on; verified-only export | Red suite + live chain run | **Verified** | — |
| M02-04 | Red | LLM-endpoint **red-teaming** (probes LLM apps) | `orchestrator/llm.py` (`_probe_leak/_probe_output`) | discovery path | Red suite | **Verified** | *does not itself call an LLM* — correctly classified as offensive probe, no Ollama dep |
| M03-02 | Red | Reflection/context inspector | `orchestrator/context_inspector.py` | orchestrator | Red suite | **Verified** | heuristic (sink-context), not LLM |
| M06-02 | Blue | ML anomaly detector | `detection/ml.py` (sklearn) | `detection/engine.py` | Blue `test_detection.py` | **Verified** | ML, not LLM |
| M06-03 | Blue | XAI / SHAP | `xai/shapley.py` | attached to each alert | Blue `test_detection.py` | **Verified** | — |
| M06-04 | Blue | **LLM/RAG alert triage** | `triage/rag.py` → TF-IDF MITRE KB + Ollama `/api/chat` (structured), template fallback | `service.py:144,194 triage.brief()` | Blue suite (template path) + **live chat this audit** | **Verified** (raw path) | suite exercises fallback; no live-Ollama app-path test |
| M08-01 | GRC | Regulatory **RAG retrieval** | `regulatory_rag/backends.py` (Ollama embed `nomic-embed-text:v1.5` + Chroma) | `regulatory_rag/service.py` | GRC `test_rag_pure.py` (hashing+memory) + **live embed this audit** | **Verified** (raw path) | suite uses offline doubles |
| M08-02 | GRC | PDF ingestion / chunking / embedding | `regulatory_rag/extraction.py`, `pdf_security.py` | ingestion endpoint | GRC `test_api_regulatory.py` | **Verified** | — |
| M08-03 | GRC | **LLM policy drafting** | `policy/service.py:146 backends.llm.generate_json()` → `ai_draft`; `template` fallback | policy endpoint | GRC suite (disabled→template) + **live chat this audit** | **Verified** (raw path) | suite uses disabled LLM |
| M09-01/02 | GRC | Mapping **candidates** (embeddings/cosine) | `compliance/service.py:470-525 candidates()` | compliance endpoint | GRC suite + **live embed** | **Verified** | similarity suggests only; human classifies |
| M10-02 | GRC | "AI-assisted" SPOF/STRIDE | `risk_engine/dashboard.py`, `spof.py` | risk dashboard | GRC `test_methodologies_and_spof.py` | **Verified (deterministic)** | **No LLM** (`methodologies.py`/`scoring.py` state "No LLM… A-03"); SRS wording "AI-assisted" is rule-based here |
| E02 | Blue | Concept-drift / low-confidence fallback | `detection/ml.py` confidence + `low_confidence` flag | triage inserts "confirm manually" | Blue suite | **Partial** | no explicit drift detector/retrain trigger |
| E05 | All | FinOps usage metering | Red `planner.py` + Blue `rag.py` + GRC `backends.py` all write usage lines (model, tokens, latency, no prompt/secret) | per-call | suites | **Partial** | no aggregated dashboard / unit-economics UI |
| E06 | All | AI quality gates & provider fallback | deterministic fallback everywhere (template/offline) | — | — | **Not implemented** | fallback ≠ quality-gate scoring; single provider (Ollama) |

### E.2 Model / provider config per subsystem (from `.env.example` + code)
- **Shared Ollama** (STD §8), core network only, never published: `OLLAMA_BASE_URL=http://ollama:11434`.
- **Chat:** `qwen2.5:3b-instruct-q4_K_M` — GRC (`/api/chat`, structured `format=schema`, `num_ctx 8192, temp 0, seed 42, num_predict 1024`), Blue (`/api/chat`, `num_predict 512`), Red planner (`/api/generate`, `format=json, temp 0`).
- **Embeddings:** `nomic-embed-text:v1.5` via `/api/embed` (GRC, batched 32) → **768-dim** (observed).
- **Offline doubles:** GRC `GRC_EMBEDDER=hashing` (`HashingEmbedder` 512-dim, reports `retrieval_mode`), `GRC_VECTOR_STORE=memory`, `GRC_LLM_BACKEND=disabled`; Red `planner enabled=False`; Blue `ollama_url=None` → `template_brief`.

### E.3 Runtime verification — live inference observed this audit (safe, synthetic, local only)
| Path | Endpoint | Result |
|------|----------|--------|
| GRC embeddings | `POST ollama:11434/api/embed` `nomic-embed-text:v1.5` | **ok**, 1541 ms, **dim 768** |
| GRC/Blue chat | `POST /api/chat` `qwen2.5:3b-instruct-q4_K_M`, structured output | **ok**, 8467 ms, prompt 36 / completion 26 tok, valid JSON, coherent |
| Red A-03 planner | `POST /api/generate` `format=json` | **ok**, 4662 ms, **valid permutation** `["a","b"]`, CVSS-first rationale |

All three models present & healthy; structured output honored; usage counts returned.

### E.4 Runtime architecture & data flow
`Recon → hypotheses → (A-03 planner reorders, advisory) → engines → R1 deterministic gate → verified findings → GRC (API-03) → inherent risk`; GRC RAG: `PDF → chunk → embed(nomic) → Chroma(cosine, authz filter) → qwen chat(structured) / template fallback → citations`; Blue: `telemetry → normalize → rules+ML → SHAP → TF-IDF MITRE retrieve → qwen brief(explains only) → SOAR(rules/ML/tier only)`; closed loop back to GRC residual risk (API-04). **AI never decides**: Red R1 gate, GRC human classification, Blue SOAR are all deterministic.

### E.5 Hallucination & reliability risks (well-contained)
- **Red:** planner output accepted only as an **exact permutation**; vuln existence decided by the deterministic R1 gate; findings exported verified-only. **Lowest risk.**
- **GRC:** LLM drafts policies and answers over **retrieved, authz-filtered clauses with citations**; mapping classification is human + reviewed; `DisabledLLM`→template fallback. Residual: a draft policy is `ai_draft` and needs human approval (enforced).
- **Blue:** LLM **explains only**; prompt-injection hardening (`<evidence>` data block, control-char strip, `</evidence>` escape, system prompt); invalid JSON → deterministic `template_brief`. Residual: brief wording could mislead but never triggers containment.

### E.6 Resource / performance limitations
- Chat ~8.5 s/call at `num_predict` 512–1024 on CPU (model 1.9 GB); embed ~1.5 s. 120 s timeout → fallback. Single Ollama instance shared by 3 subsystems (no queueing/concurrency control observed) — a load risk under parallel exercises. Chroma heavy native dep (Windows local installs non-trivial; container is the supported path).

---

## Part F — Remaining gaps & recommended fixes (prioritized)

1. **(Med) Live-Ollama app-path smoke tests.** Suites verify logic via doubles; raw endpoints verified here. Add opt-in smoke tests (or a documented manual step) that run **GRC RAG query with `GRC_LLM_BACKEND=ollama`**, **Blue triage with `OLLAMA_BASE_URL` set**, and **Red CLI/service with planner enabled** against the stack — to verify the app's own code path, not just the raw model.
2. **(Low/Doc) M10-02 wording.** Implementation is deterministic STRIDE/SPOF (no LLM). Either document "AI-assisted" as rule-based, or add an advisory-only LLM suggestion with the same A-03 guardrails.
3. **(Low) E02 drift.** Add an explicit concept-drift signal / retrain-or-escalate trigger beyond the current low-confidence flag.
4. **(Low) E05 FinOps dashboard.** Usage lines exist in all three subsystems; aggregate them into the unit-economics view the SRS describes.
5. **(Low) E06 quality gates.** Add output-quality scoring + (optional) second-provider fallback; today only deterministic fallback exists.
6. **(Infra) Dependency deprecations.** PuLP `LpVariable`/`PULP_CBC_CMD` and Starlette testclient/httpx warnings are library deprecations; pin/upgrade before they become errors. Not defects.

**No actual implementation defects were found** in Blue, GRC, shared contracts, or the AI/LLM paths: 0 failed, 0 skipped across Blue (81) + GRC (223); all warnings are third-party deprecations; every AI component has a verified safe fallback and a deterministic decision authority.

---

## Part G — Constraints honored
No application code, Docker config, dependencies, or prompts were modified. The committed `docs/srs-compliance-matrix.md` was not touched. No commits were created. Container changes were ephemeral and confined to `/tmp` (test runner + copied test layout). No data/volumes/containers/files were deleted. Nothing was pushed, merged, or PR'd. No fabricated results — every "Verified" is backed by an executed suite or an observed live inference quoted above.

**Awaiting approval before any code change.**
