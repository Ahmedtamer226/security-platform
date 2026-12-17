# Red-only lab (local, isolated)

A deliberately vulnerable target plus an out-of-band (OOB) listener, so Red's **live**
pieces — reconnaissance and out-of-band verification — can run against something real
without ever leaving this machine. Synthetic data only. Never run near production.

## What's here

| Service | Image command | In-network alias | Published (loopback only) |
|---|---|---|---|
| `vulnapp` | `python vulnapp/app.py` | `flask-lab.lab` | `127.0.0.1:8099` |
| `oob` | `python oob/listener.py` | `oob-listener.lab` | `127.0.0.1:18080` |

Both run from one `python:3.12-slim` image, stdlib only (no pip step), as `nobody`.

`vulnapp` mirrors the synthetic `WebLab` the unit tests use, so a live crawl yields the
same attack surface the offline engines are exercised against:

- `GET /search?q=` — reflected XSS; a quote in `q` returns a DB error (error-based SQLi);
- `GET /profile` — reflects `Origin` into `Access-Control-Allow-Origin` (open CORS), and
  sets no anti-framing header (clickjacking);
- `POST /rest/user/login` — returns a stub bearer token;
- `GET /rest/products` — a benign authenticated 200 (the XSS PoC's control step);
- `GET /fetch?url=` — server-side fetch (SSRF), **restricted to lab hosts** (`OOB_ALLOW`),
  so even a successful SSRF cannot leave the lab.

`oob` records any request carrying a correlation token (in the path or the Host label) and
serves `GET /__hits` so a probe can confirm its own callback arrived.

## Isolation (team plan scope rule 1; SRS M04-01)

- Published ports bind to `127.0.0.1` only — nothing is reachable off this host.
- The services share a private bridge on `172.20.0.0/16`, the subnet `config/scope.yaml`
  allowlists; `vulnapp` reaches `oob` by its in-network alias.
- The SSRF fetch allowlist (`OOB_ALLOW`) keeps server-side fetches inside the lab.

## Run it

```bash
# bring the lab up
docker compose -f red/lab/docker-compose.yml up --build -d

# live recon crawl -> one Attack Surface Map under the output dir
cd red
MODE=standalone FIXTURES_DIR="$PWD/lab/fixtures" \
EXERCISE_RUN_ID=66f67171-8704-4437-9b92-de4f9b4715af \
  .venv/Scripts/python.exe -m red_team.recon --scope config/scope.yaml --output /tmp/lab-recon

# confirm a live out-of-band callback (SSRF -> OOB listener)
curl "http://127.0.0.1:8099/fetch?url=http://oob-listener.lab:8080/probe-token-abc123"
curl http://127.0.0.1:18080/__hits          # -> {"hits": ["probe-token-abc123", ...]}

# tear it down
docker compose -f red/lab/docker-compose.yml down
```

## What is live vs offline

**Live** against this lab: the recon crawl (`red_team.recon` opens real connections through
the scope guard) and out-of-band verification (the OOB listener observes real callbacks).

**Offline by design**: the M02–M04 attack engines. `Session` and `run_engine` accept only an
`httpx.MockTransport`; driving them against a live transport is a separately approved step
(see `src/red_team/orchestrator/engine.py`). So the campaign (`python -m red_team`) replays
and verifies offline — the anti-hallucination gate is unchanged — while recon and OOB are the
genuinely live pieces. Wiring the engines to this lab is tracked in `INTEGRATION.md`.
