# Blue Team service (CNC 411)

Owner: Youssef. Modules: **M05** telemetry ingestion and normalization, **M06** hybrid
detection + XAI + confusion matrix, **M07** vendor-neutral SOAR and safe containment.

```
logs ─► collectors ─► normalizer ─► rules + ML (+SHAP) ─► RAG brief ─► incidents
 (M05-01..03)        (M05-04)       (M06-01..03)          (M06-04)        │
                                                                          ▼
GRC API-04 ◄── KPIs + PoC retest (M07-04) ◄── drivers (M07-01) ◄── safety gate (M07-02/03)
```

## Quick start (no Docker)

```bash
cd blue
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[service,xai,dev]"
python -m blue_team generate-samples   # synthetic lab logs + ground truth -> samples/
python -m blue_team train              # model -> models/blue_rf.joblib (about 5 s)
python -m blue_team evaluate           # confusion matrix + threshold sweep -> reports/
MODE=standalone python -m blue_team demo   # the whole Blue story, step by step
MODE=standalone python -m blue_team serve  # API + SOC workbench on http://127.0.0.1:8000
pytest -q                              # 81 tests, no network
```

## Docker

```bash
# CNC 411 alone (Standalone Mode, fixtures + sample logs):
docker compose -f blue/docker-compose.blue.yml up --build blue
# open http://127.0.0.1:8003 and click "Ingest lab logs"

# Integrated lab (with the team's root compose file): lab proxy + log simulator too
MODE=integrated BLUE_LOG_DIR=/var/log/lab BLUE_SERVICE_TOKEN=... \
docker compose -f docker-compose.yml -f blue/docker-compose.blue.yml --profile integrated up --build
```

## Layout

```
blue/
├── config/blue.yaml           # thresholds, rules, tiers, protected list, playbooks, drivers
├── contracts/normalized_event.schema.json
├── fixtures/api01_assets.json # stand-in for Hamo's grc/assets.json (used only if that is missing)
├── samples/                   # generated synthetic logs + ground_truth.json
├── reports/                   # confusion_matrix.{json,md,png}, threshold_tradeoff.png
├── src/blue_team/
│   ├── collectors/            # fortigate, suricata, lab_proxy, windows, linux   (M05-01..03)
│   ├── normalizer.py          # one canonical event                               (M05-04)
│   ├── events.py              # NormalizedEvent + API-02 Correlation (kept apart, DEP-02)
│   ├── detection/rules.py     # 6 correlation rules                               (M06-01)
│   ├── detection/features.py  # 17 window features, DEP-02 lock                   (M06-02)
│   ├── detection/ml.py        # Random Forest + Isolation Forest drift guard      (M06-02, E02)
│   ├── detection/engine.py    # hybrid alerts with XAI                            (M06-03)
│   ├── xai/shapley.py         # SHAP (exact) or seeded permutation Shapley        (M06-03)
│   ├── triage/rag.py          # MITRE RAG + local Ollama brief, template fallback (M06-04)
│   ├── evaluation/confusion.py# TP/TN/FP/FN, P/R/F1, threshold sweep              (M06-05)
│   ├── soar/                  # intents, safety gate, playbooks, drivers, vpatch  (M07-01..03)
│   ├── integration/           # assets (API-01), GRC client (EX-01/API-03R/API-04),
│   │                          # incident v1.0 + KPIs, PoC retest                  (M07-04)
│   ├── service.py             # BlueService: the full pipeline
│   ├── api.py + web/          # FastAPI + SOC XAI triage workbench
│   └── cli.py                 # generate-samples | train | evaluate | run | demo | serve
└── tests/                     # unit + contract tests (network kill-switch autouse)
```

Shared files owned by Blue: `shared/contracts/schemas/incident.schema.json`,
`shared/fixtures/blue/`, `lab/proxy/` (nginx sensor + containment enforcement).
Design decisions: `docs/adr/ADR-006` to `ADR-009`.

## Results (synthetic test set, threshold 0.5)

| Detector | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| rules | 60 | 1948 | 10 | 30 | 0.857 | 0.667 | 0.750 |
| ML | 86 | 1957 | 1 | 4 | 0.989 | 0.956 | 0.972 |
| hybrid | 90 | 1947 | 11 | 0 | 0.891 | 1.000 | 0.942 |

Full table, per-attack recall and charts: `reports/confusion_matrix.md`.

## Honest limits

- All telemetry is synthetic (A-01). Numbers show the method, not real-world accuracy.
- FortiGate, iptables and AD drivers run as dry runs in the lab (no real devices); the lab
  proxy driver is the live enforcement point.
- The PoC retest uses the lab twin until Ahmed's replay library gets an approved live lab
  transport; the adapter for his library is ready (`RedLibraryReplayer`).
- `requirements.lock` still has to be generated with pip-tools (STD s.10).
