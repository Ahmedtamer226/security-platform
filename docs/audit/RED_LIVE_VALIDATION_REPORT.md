# Red Team Live Validation Report

**Commit:** `main` @ `64586ad`. **Target:** OWASP Juice Shop in the isolated lab (`juice-shop.lab:3000`, asset `fafa96fe-7dd9-4230-917e-43925ba830d2`). No external or out‑of‑allowlist target was used.

---

## 1. Is the Chain Planner connected to the live campaign execution path? — **NO**
Evidence (`git grep` over `red/`):
- `compose_chain` / `ChainPlan` / `ChainLink` are **defined** in `red/src/red_team/orchestrator/chain_planner.py`.
- The **only consumers** are:
  - `red/lab/chain_attack.py` (standalone demo script), and
  - `red/tests/unit/test_orchestrator_chain_planner.py`, `test_finding_builder.py` (unit tests).
- **No** import/call of the chain planner exists in `red/src/red_team/campaign.py`, `cli.py`, `service/run_api.py`, or `orchestrator/engine.py`/`planner.py`.

The run‑trigger API (`POST /api/v1/red/runs`) invokes `red_team.cli.main` → recon + campaign → the single‑weakness offensive engines. **The campaign does not build multi‑step chains**; chaining is a separate module exercised only by the demo script and tests.

**Consequence:** M03‑03 is a *working, unit‑tested, independently runnable capability*, but it is **not integrated into the autonomous campaign**. For the live demo it must be launched explicitly via `chain_attack.py`.

## 2. Can a real multi‑step chain execute against an authorized lab target? — **YES**
Executed live via `red/lab/chain_attack.py` inside the Red container against `juice-shop.lab`:
- **Step 1 (s1)** — SQL‑injection auth bypass: `POST /rest/user/login` body `{"email":"' OR 1=1--","password":"x"}` → `200`, extracts `$.authentication.token` (CWE‑89).
- **Step 2 (s2)** — broken access control: `GET /api/Users` with `Authorization: Bearer {{s1.token}}` → `200`; success asserts `$.status == success` **and** `$.data[10].email != ""` (CWE‑285, T1087).
- **Control check** — benign `GET /rest/products/search?q=apple` with the same session → `200` (`result: passed`), proving the target is reachable and the session valid (two‑account/benign‑vs‑malicious discrimination).
- **Replay result:** `vulnerable`; both steps `expected_met=true`; `replay.status: verified`, `verifier: two_account`.
- Ran through the unchanged **R1 verify‑then‑promote gate** and `PortRestrictedGuard(allowed_ports={3000})` — allowlist enforced at transport level.

## 3. Are findings generated and delivered to GRC/Blue? — **YES**
- A verified chain **Finding v1.0 + SARIF 2.1.0** was produced (`red/lab/evidence/chain_finding.json` / `.sarif`): `verified: true`, `cwe: CWE-285`, `cvss 6.5`, `chain_steps` = 2 ordered nodes (`sqli.auth_bypass` → `bac.user_enumeration`).
- Delivered to GRC via **API‑03**: `201 accepted`, `inherent_risk_updated: true` (M10‑03).
- Readable by Blue via **API‑03R**: `200` with full chain + SARIF (see INTEGRATION report).

## 4. Allowlist / safety — **PASS**
- Transport‑level allowlist (`scope/guard.py`, `pinned_backend.py`) restricted traffic to the lab; `PortRestrictedGuard` limited ports.
- Anti‑hallucination: only the replay‑verified finding was promoted; GRC independently rejects unverified findings (`422`).

## 5. Gaps / recommendations
| Severity | Item |
|---|---|
| **High** | Chain Planner not wired into the campaign path — decide integration vs documented demo entrypoint. |
| **High** | `chain_attack.py` is **not baked into the Red image** — it must be `docker cp`‑ed into the container each run, so the live chain is not reproducible from the published image alone. |
| Low | `red/src/red_team/engines/` is an empty package; domain logic lives under `orchestrator/`. |

> Verdict: the mandatory M03‑03 chain is **genuinely functional end‑to‑end** (plan → live execute → verify → deliver to GRC → readable by Blue), but its **packaging/integration into the autonomous run path is incomplete**.
