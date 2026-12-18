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

- `GET /search?q=` — reflects `q` (reflected XSS); a lone quote returns a DB error
  (error-based SQLi), but the alphanumeric XSS canary reflects cleanly at 200, so the two
  probes don't collide (mirrors the offline `WebLab`);
- `GET /profile` — reflects `Origin` into `Access-Control-Allow-Origin` with credentials
  (open CORS), and sets no anti-framing header (clickjacking) — the *vulnerable* control;
- `GET /secure` — restricted CORS (`https://trusted.lab` only) plus `X-Frame-Options: DENY`
  and a `frame-ancestors 'none'` CSP — the *safe* control the weakness checks compare against;
- `POST /rest/user/login` — returns a stub bearer token;
- `GET /rest/products` — a benign authenticated 200 (the XSS/SSRF PoC's control step);
- `GET /fetch?url=` — server-side fetch (SSRF), **restricted to lab hosts** (`OOB_ALLOW`),
  so even a successful SSRF cannot leave the lab. A per-run correlation token in the URL is
  carried to the OOB listener, so a blind-SSRF callback is tied to the run that caused it.

`oob` records any request carrying a correlation token (in the path or the Host label) and
serves `GET /__hits/<token>` → `{"seen": bool}` so a probe can confirm its own callback
arrived (and a token never sent reads back `false` — the anti-hallucination control).

## Isolation (team plan scope rule 1; SRS M04-01)

- Published ports bind to `127.0.0.1` only — nothing is reachable off this host.
- The services share a private bridge on `172.20.0.0/16`, the subnet `config/scope.yaml`
  allowlists; `vulnapp` reaches `oob` by its in-network alias.
- The SSRF fetch allowlist (`OOB_ALLOW`) keeps server-side fetches inside the lab.

## Run it

The whole live chain — recon → attack → verify → Finding + SARIF → queue, plus the
CORS / clickjacking / error-SQLi checks and the anti-hallucination control — is one command:

```bash
cd red/lab && docker compose up --build -d     # bring the lab up
cd .. && .venv/Scripts/python.exe lab/live_attack.py
```

It prints an honest per-attack-type report (found-and-verified-live vs tried vs not
representable — nothing rounded up) and the paths to the recon ASM, the queued Finding, and
the audit log. It can take a few minutes: a verified-live reflected-XSS attempt renders the
captured response in a real headless browser. Tear down with `docker compose down` in `red/lab`.

Lower-level entry points, if you want the pieces on their own:

```bash
cd red
# live recon crawl -> one Attack Surface Map (reads the login HAR under lab/fixtures/inputs)
MODE=standalone FIXTURES_DIR="$PWD/lab/fixtures" \
EXERCISE_RUN_ID=66f67171-8704-4437-9b92-de4f9b4715af \
  .venv/Scripts/python.exe -m red_team.recon --scope config/scope.yaml \
    --output /tmp/lab-recon --inputs lab/fixtures/inputs

# the campaign, live against the lab (opt-in): add --live to drive the engines
.venv/Scripts/python.exe -m red_team --scope config/scope.yaml --recon-dir /tmp/lab-recon \
  --output /tmp/lab-out --no-llm --live
```

## What is live vs offline

**Live** against this lab: the recon crawl, out-of-band verification (the OOB listener
observes real callbacks), and — behind the explicit `--live` opt-in — the M02–M04 attack
engines and the R1 replay.

**Off by default**: without `--live`, `Session` and `run_engine` accept only an
`httpx.MockTransport`, so the campaign replays and verifies offline. `--live` swaps in the
scope-guarded `PinnedHTTPTransport`, port-pinned to this lab's own ports (`red_team.live_runner`),
and nothing else: a target outside the lab — another host or port, a redirect, or a rebound
DNS answer — is refused before a socket opens. The anti-hallucination gate is identical in
both modes: a Finding comes only from a replay that actually observed `vulnerable`, and the
safe control (`/secure`, a benign `q`, a token never sent) yields none. See `INTEGRATION.md` §5.
