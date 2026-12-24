# Docker & Runtime Validation Report

**Commit:** `main` @ `64586ad`. Root project name: `secplat`. Compose is `include:`‑based (per‑team files merged).

---

## 1. Compose composition
`docker-compose.yml` includes `grc/docker-compose.grc.yml`, `blue/docker-compose.blue.yml`, `red/docker-compose.red.yml`.
Services: **ollama, ollama‑pull, frontend** (root) · **grc** · **blue, blue‑logsim, lab‑proxy** · **red, lab‑flask, lab‑juiceshop, oob**.
`docker compose --env-file .env.example config` parses cleanly (exit 0).

## 2. Network isolation & port exposure — **PASS**
| Item | Finding |
|---|---|
| Published ports | All bound to `host_ip: 127.0.0.1` (GRC 8001, Red 8002, Blue 8003, Frontend 8090) — no `0.0.0.0` exposure |
| `core` network | `172.21.0.0/24` (not internal — needs Ollama + inter‑service) |
| `lab` network | `172.20.0.0/16`, **`internal: true`** (no egress) |
| `lab-backend` network | `172.22.0.0/24`, **`internal: true`** |
| Ollama | on `core` only, **not published** (SRS: lab cannot reach it) |

Satisfies A‑02 (isolated sandbox) and the SRS self‑DoS/allowlist intent at the network layer.

## 3. Operating modes — PARTIAL
- `MODE` env drives standalone vs integrated: `MODE: ${MODE:-standalone}` on grc/blue/red; `.env.example` ships `MODE=standalone`; this audit ran in `integrated`.
- **Integrated mode: verified live** (see INTEGRATION report). **Standalone‑with‑fixtures mode was not re‑run** in this audit → PARTIAL.

## 4. Persistence across restart — **PASS**
Named volumes: `secplat_grc-data`, `secplat_grc-uploads`, `secplat_ollama-models`, `secplat_red-runs`, `secplat_llm-usage`, `secplat_lab-*`.
Test: finding present (`GET … → 200`) → `docker compose down` (volumes kept) → `up -d` → finding still present (`GET … → 200`). **Data survived the restart.**

## 5. Clean‑start from a fresh `up` — **FAIL (IMPORTANT, availability)**
Observed on `docker compose down` then `up -d`:
- Startup ordering worked for Ollama→GRC (`ollama Healthy` gate), and GRC/Red/Frontend reached **healthy**.
- **Blue reached `unhealthy`** and stayed down. Container log:
  ```
  BlueService.__init__ → AssetRegistry.from_payload(self.grc.assets())
  grc_client.py:90 GET /api/v1/assets/profile
  GrcError: GET /api/v1/assets/profile failed after retries: <urlopen error [Errno 111] Connection refused>
  ```
- **Root cause:**
  1. `blue/docker-compose.blue.yml` declares **no `depends_on`** on GRC — nothing orders Blue after GRC.
  2. Blue's GRC client retry budget is **~4 s** (`grc_client.py`: `backoff=(1.0, 3.0)`), shorter than GRC's cold start.
- **Recovery:** `docker compose up -d blue` after GRC is healthy → Blue becomes **healthy** (confirms a startup race, not a persistent fault).
- **Impact:** an unattended `docker compose up` can leave the SOC service down. For a graded "clean `docker-compose up`" demo (Gate 2 exit criterion) this is a real risk.

### Recommended fix (not applied — audit only)
- Add to the Blue service:
  ```yaml
  depends_on:
    grc:
      condition: service_healthy
  ```
- and/or widen Blue's startup retry budget for the first GRC call.

## 6. Health checks & service state (steady state)
After warm‑up, `docker compose ps` shows **grc, red, blue, frontend, ollama = healthy**; lab‑flask, lab‑juiceshop, lab‑proxy, oob = up (no healthcheck). `ollama-pull` is a one‑shot that exits after pulling models.

## 7. Security‑settings note
No security control was weakened to make anything pass. The build‑time Avast CA trust (`*/avast-root.pem`, `PIP_CERT`) is a dev‑machine trust anchor only; no `--trusted-host` / TLS‑verification disabling is used. `.env` (real tokens) is git‑ignored; `.env.example` has none.
