# Application-Level LLM Integration Verification — Phase 2 Results

**Date:** 2026-12-25. **Scope:** prove the LLM is invoked and consumed by each subsystem's **own application code path** (not just the raw Ollama endpoint). Each subsystem run independently, synthetic data only, local Docker services only. **No source/prompt/Docker/model/dependency/test changes; no commits; no deletion of containers, volumes or data.** The SRS matrix was not modified.

**Shared services used:** `secplat-ollama-1` (healthy, `ollama:11434`, core network). Models: `qwen2.5:3b-instruct-q4_K_M`, `nomic-embed-text:v1.5`.

**Result: all three subsystems PASS on the real application path with real Ollama** (no mock, no fallback).

---

## 1 — Red Team (418) — advisory attack planner

| # | Evidence | |
|---|----------|---|
| 1 | **Command** | `docker compose exec -e OLLAMA_BASE_URL=http://ollama:11434 -e OLLAMA_CHAT_MODEL=qwen2.5:3b-instruct-q4_K_M red python -` → `_build_planner(out, enabled=True, base_url, model).order(plan)` on a 3-item synthetic `HypothesisPlan` (business_logic/api_mobile/web_session) |
| 2 | **Application entry point** | `red_team.cli._build_planner` (cli.py:413, the real CLI/service factory) → `AttackPlanner.order()` (planner.py:97) — the same call the live campaign makes at `campaign.py:130`. CLI `--no-llm` **omitted** (planner enabled) |
| 3 | **Model / provider** | `qwen2.5:3b-instruct-q4_K_M` via **Ollama** `POST /api/generate` (`format=json`, `temperature=0`) |
| 4 | **Proof of real invocation** | `PlanResult.source == "llm"`, `outcome == "ok"` (any failure path would be `source=="fallback"`) |
| 5 | **Proof app consumed response** | returned a validated **permutation** `['business_logic-0','api_mobile-0','web_session-0']` (CVSS-ordered) with parsed `rationale`: *"business_logic attack has highest CVSS score … most promising to start with"*. The reorder was applied by `_reorder` (exact-permutation check passed) |
| 6 | **Usage log** | `/tmp/redsmoke/llm-usage/red.jsonl`: `{"service":"red","component":"attack-planner","model":"qwen2.5:3b-instruct-q4_K_M","latency_ms":11661,"n_items":3,"source":"llm","outcome":"ok"}` |
| 7 | **Expected vs actual** | expected `source=="llm"` → **actual `source=="llm"`** ✅ |
| 8 | **Time / errors** | 11.67 s; no errors |
| 9 | **Real vs mock** | **Real Ollama** |

---

## 2 — Blue Team (411) — LLM/RAG alert triage

| # | Evidence | |
|---|----------|---|
| 1 | **Command** | `docker compose run --rm --no-deps blue python -` → `BlueService(load_settings(env={OLLAMA_BASE_URL, OLLAMA_CHAT_MODEL, BLUE_LLM_USAGE_FILE, MODE=standalone}), train_and_save(...))`; `write_scenario(generate_scenario(5), logs)`; `svc.process_directory(logs, year=2026)` |
| 2 | **Application entry point** | `BlueService.process_directory → process_events()` (service.py:194) → `Triage.brief()` (triage/rag.py:171); triage built at service.py:144. Same pipeline as `POST /api/v1/blue/ingest` |
| 3 | **Model / provider** | `qwen2.5:3b-instruct-q4_K_M` via **Ollama** `POST /api/chat` (structured `BRIEF_SCHEMA`) |
| 4 | **Proof of real invocation** | **10 of 10** alerts have `triage_engine == "ollama:qwen2.5:3b-instruct-q4_K_M"`; **0** used `template` (the fallback marker) |
| 5 | **Proof app consumed response** | `alert.triage_brief` stored and grounded in the alert's own data, e.g. *"An attacker attempted to authenticate using 22 distinct accounts on the DC01 server … indicative of a password spraying attack."* |
| 6 | **Usage log** | `/tmp/bluesmoke/llm_usage.jsonl`: **10 lines**; last `{"service":"blue","task":"alert_triage","model":"qwen2.5:3b-instruct-q4_K_M","prompt_tokens":915,"completion_tokens":172,"latency_ms":16771}` |
| 7 | **Expected vs actual** | expected ≥1 `ollama:` engine → **actual 10/10** ✅ |
| 8 | **Time / errors** | 184 s (~18 s/alert); no errors |
| 9 | **Real vs mock** | **Real Ollama** |

---

## 3 — GRC (419) — regulatory RAG + policy generation

Run via the real FastAPI app (`app.main.create_app(load_settings(env))`) with **live backends** (`GRC_EMBEDDER=ollama`, `GRC_VECTOR_STORE=chroma`, `GRC_LLM_BACKEND=ollama`) and an **ephemeral SQLite DB + Chroma dir under `/tmp`** — the running GRC's persistent data was **not touched**.

| # | Evidence | |
|---|----------|---|
| 1 | **API requests** | `POST /api/v1/regulations/documents` (synthetic PDPL PDF), `GET /documents/{id}`, `POST /api/v1/regulations/ask`, `POST /api/v1/policies/generate`; authz: second `restricted` doc + `red_operator` `GET /documents` & `/documents/{id}` |
| 2 | **Application entry point** | real routes → `rag.ask()` (service.py:401) and `policy.generate → backends.llm.generate_json()` (service.py:483); embedding+store on index path (service.py:253-266). App built from the same `create_app` the container serves |
| 3 | **Model / provider** | embed `nomic-embed-text:v1.5`, chat `qwen2.5:3b-instruct-q4_K_M` via **Ollama**; vector store **ChromaDB** (cosine) |
| 4 | **Proof of real invocation** | index → `embedder="ollama:nomic-embed-text:v1.5"`, 4 chunks, `flagged_chunk_count=1`. ask → `retrieval.embedder="ollama:nomic-embed-text:v1.5"`, `retrieval.store="chroma"`, `explanation.model="ollama:qwen2.5:3b-instruct-q4_K_M"`, `ai_generated=True`, `status="answered"` (doubles would read `hashing-512`/`memory`/`disabled`) |
| 5 | **Proof app consumed response** | cited answer *"A controller shall notify the synthetic authority of a personal data breach within seventy-two hours …"*; `cited_source_ids=['S1']` ⊆ 4 citations; **policy generate → 201, 3 policies, `origin=ai_draft`, levels policy/standard/sop** |
| 6 | **Usage log** | GRC emits a structured `llm.usage` **log event** per `OllamaChat` call (`backends.py` `log.info("llm usage", extra={prompt_tokens, completion_tokens, latency_ms})`) — it goes to the app log stream, **not a JSONL file**, so no file was captured here; invocation is evidenced by the response `model`/`ai_generated` fields and the 12.0 s latency |
| 7 | **Expected vs actual** | expected answered + ollama/chroma backends + `ai_draft` + authz enforced → **all actual** ✅ |
| 8 | **Time / errors** | ask 12.0 s. One error during the **test's** first authz step: `KeyError: 'document_id'` — cause: re-uploading **identical** PDF bytes returns **409 duplicate** (`{'error','record'}`), i.e. correct dedup, not an app fault. Re-run with distinct content passed |
| 9 | **Real vs mock** | **Real Ollama + real Chroma** |

**Source-reference & authorization enforcement (confirmed):**
- Injection guard: ask returned warning *"S1 contains text resembling instructions to an AI; it was neutralised before reaching the model"* (planted injection in the synthetic doc's Article 3) — the model never saw raw instructions.
- Cited-only answers: `cited_source_ids ⊆ retrieved citations`; uncited answers are discarded by `ask()`.
- Document authorization: a `restricted` document is **not in** a `red_operator`'s `GET /documents` list, direct `GET /documents/{id}` → **404**, while admin → **200**.

---

## Consolidated verdict
| Subsystem | App entry point exercised | Live model | Invoked | Consumed | Usage evidence | Verdict |
|-----------|---------------------------|-----------|---------|----------|----------------|---------|
| Red | `_build_planner → AttackPlanner.order` | qwen2.5:3b-instruct-q4_K_M (/api/generate) | source=llm | reorder applied | red.jsonl (source=llm) | **PASS** |
| Blue | `BlueService.process_events → Triage.brief` | qwen2.5:3b-instruct-q4_K_M (/api/chat) | 10/10 ollama | brief stored | llm_usage.jsonl ×10 | **PASS** |
| GRC | `rag.ask` + `policy.generate` (FastAPI routes) | nomic-embed + qwen (+Chroma) | ollama/chroma/answered | cited answer + ai_draft | `llm.usage` log event | **PASS** |

The earlier matrix caveat — *"application-level Ollama smoke tests pending"* — is now **closed by this pass**. No application defect was found. The only error encountered was in the test harness (duplicate-content upload), caused by correct application dedup, and was resolved by using distinct synthetic content.

### Safeguards honored
Each subsystem run independently; only local Docker services + synthetic data; no external targets; no full attack campaign (Red used a synthetic plan only); no changes to source, prompts, Docker config, model settings, dependencies or tests; nothing deleted; GRC used an ephemeral `/tmp` DB + Chroma so **persistent GRC data was untouched**; all gates/fallbacks preserved (verified-only, advisory-permutation planner, injection neutralisation, cited-only answers). Ephemeral artifacts live only under container `/tmp`.

**No fixes attempted. Awaiting approval before any change.**
