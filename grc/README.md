# GRC service (Hamo, CNC 419)

Central GRC service of the Red–Blue–GRC platform. Phase 1 delivers the foundation that
Red and Blue integrate with: asset registry + **API-01**, exercise management, **API-03 /
API-03R** (findings), **API-04** (incidents), deterministic live risk updates, service and
human authentication, RBAC and audit logging.

Contract: *Shared Technical Standards v1.0*. Where the master prompt and the Standards
differ, the Standards win; differences are listed in
[`docs/grc/phase-1-report.md`](../docs/grc/phase-1-report.md).

## Run locally (no Docker)

```bash
cd grc
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock -r requirements-dev.lock      # see "Lock files" below
cp ../.env.example ../.env && python -m app.cli gen-tokens     # paste tokens into ../.env
set -a && source ../.env && set +a
export GRC_DATABASE_URL=sqlite:///./data/grc.db FIXTURES_DIR=../shared/fixtures
uvicorn app.main:create_app --factory --port 8001 --reload
```

Open <http://127.0.0.1:8001/docs> for Swagger. On first start in `MODE=standalone` the
service loads `shared/fixtures/grc/assets.json` (13 synthetic assets, tiers 1–4), creates
the fixed standalone exercise `66f67171-8704-4437-9b92-de4f9b4715af`, and creates the
bootstrap admin from `GRC_BOOTSTRAP_ADMIN_PASSWORD`.

## Run with Docker

```bash
docker compose up --build grc      # from the repo root; GRC on 127.0.0.1:8001 only
curl -s http://127.0.0.1:8001/health
```

## Tests and lint

```bash
cd grc
ruff check . && ruff format --check .
pytest --cov=app --cov-fail-under=80
```

## Lock files

The Standards require Docker to install from a committed, hashed `requirements.lock`.
Generate both once (needs internet) and commit them:

```bash
pip install pip-tools
pip-compile --generate-hashes -o requirements.lock requirements.in
pip-compile --generate-hashes -o requirements-dev.lock requirements-dev.in
```

## Quick API tour

```bash
H="X-Service-Token: $RED_SERVICE_TOKEN"
curl -s -H "$H" http://127.0.0.1:8001/api/v1/assets/profile            # API-01
curl -s -H "$H" http://127.0.0.1:8001/api/v1/exercises/active          # active run
curl -s -X POST -H "X-Service-Token: $ADMIN_SERVICE_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name":"Purple demo"}' http://127.0.0.1:8001/api/v1/exercises
```

Humans log in with `POST /api/v1/auth/login` and send `Authorization: Bearer <token>`.
Admins create other users (`red_operator`, `soc_analyst`, `ciso`, `admin`) with
`POST /api/v1/users` or `python -m app.cli create-user <name> <role> "<Display>"`.

## Code map

| Layer | Where | What |
|---|---|---|
| Routes | `app/api/` | HTTP only: parse, authorize, call a service |
| Business logic | `app/modules/` | `asset_registry`, `gateway` (exercises/findings/incidents), `risk_engine` |
| DB access | `app/repositories/` | Query functions, bound parameters only |
| Models / schemas | `app/models/`, `app/schemas/` | SQLAlchemy tables / Pydantic contracts |
| Security | `app/core/` | tokens, sessions, RBAC, audit, errors, middleware |
| Migrations | `alembic/` | `alembic upgrade head` (run by the container) |

The LLM is not used anywhere in Phase 1. Risk numbers are computed in
`app/modules/risk_engine/scoring.py`; see `docs/grc/risk-methodology.md`.

## Phase 3: regulatory RAG
See `docs/grc/regulatory-rag.md`. For local runs without Ollama, set `GRC_EMBEDDER=hashing GRC_VECTOR_STORE=memory GRC_LLM_BACKEND=disabled`.

## Phases 4-6
See `docs/grc/compliance-mapping.md`, `docs/grc/risk-treatment.md` and `docs/grc/business-continuity.md`.
