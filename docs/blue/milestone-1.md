# Blue Team (CNC 411) - feature traceability

Status on 2026-12-18. "Done" means implemented and covered by tests in `blue/tests/`.

| Feature | Priority | Status | Where | Evidence |
|---|---|---|---|---|
| M05-01 multi-vendor perimeter | P0 | Done | `collectors/fortigate.py`, `collectors/suricata.py` | `test_collectors.py` |
| M05-02 Windows / AD artifacts | P0 | Done | `collectors/windows.py` | 4624/4625/4769/4688, Sysmon 1/3/13/19-21 |
| M05-03 Linux auth/syslog/auditd | P0 | Done | `collectors/linux.py` | sudo, cron/systemd, outbound sockets, arpwatch |
| M05-04 unified schema | P0 | Done | `events.py`, `normalizer.py`, `contracts/normalized_event.schema.json` | schema-validated in tests |
| M06-01 correlation rules | P1 | Done | `detection/rules.py` | T1110.003, T1558.003, T1557.002 + web, IDOR, Linux |
| M06-02 behavioural ML | P1 | Done | `detection/features.py`, `detection/ml.py`, `detection/dataset.py` | balanced training set, DEP-02 test |
| M06-03 XAI on every detection | P0 | Done | `xai/shapley.py`, `detection/engine.py` | additivity test, summaries |
| M06-04 RAG triage + MITRE | P1 | Done | `triage/rag.py`, `triage/mitre_kb.json` | template fallback, injection test |
| M06-05 confusion matrix + trade-off | P0 | Done | `evaluation/confusion.py`, `reports/` | TP/TN/FP/FN, P/R/F1, sweep |
| M07-01 vendor-neutral actions | P1 | Done | `soar/intents.py`, `soar/drivers/` | lab proxy live; iptables/FortiGate/AD dry run |
| M07-02 tiered autonomy + HITL | P0 | Done | `soar/safety.py`, `service.py` approve/reject | tier tests |
| M07-03 self-DoS guard | P0 | Done | `soar/safety.py`, `config/blue.yaml` protected list | protected-target tests |
| M07-04 virtual patch retest + KPIs | P1 | Done (lab twin) | `integration/retest.py`, `integration/incident.py` | vulnerable -> patched test |
| M01-03 / DEP-02 tag handling | P0 | Done | `events.Correlation`, `features.assert_no_correlation_fields` | identical-vectors test |
| API-04 incident contract | P0 | Done | `shared/contracts/schemas/incident.schema.json` | contract tests |
| E02 concept-drift fallback | P2 | Done | `detection/ml.py` drift guard, gate rule | low-confidence -> human |

Open items for the team:

- Hamo: confirm the KPI formulas (ADR-008) and add `shared/fixtures/grc/assets.json`
  (Blue then reads it instead of `blue/fixtures/api01_assets.json`).
- Ahmed: approve the live lab transport for the shared replay engine, so M07-04 can switch
  from the lab twin to `RedLibraryReplayer`.
- All: root `docker-compose.yml` - merge `blue/docker-compose.blue.yml` into it.
- Generate `requirements.lock` with pip-tools; run the tests on Python 3.11.
