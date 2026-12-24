# Security Platform – unified frontend

One web application for the four SRS v2.0 workspaces (Red Operator, SOC triage, CISO/GRC,
Administration) plus the unified dashboard. It reads the existing Red and Blue APIs and the
documented GRC contracts. It adds no endpoints and changes no backend. The earlier UIs
(`ui/platform.html`, `red/ui/console.html`, Blue's `web/index.html`) are untouched.

## Run

```powershell
cd frontend
npm install
npm run dev          # http://127.0.0.1:5173
npm test             # unit tests (vitest)
npm run build        # production build to dist/
```

Behind the Avast HTTPS-scanning proxy, point npm at the CA bundle instead of disabling TLS:
`$env:NODE_EXTRA_CA_CERTS = "$PWD\..\blue\avast-root.pem"`.

## Configuration and modes

`public/config.json` is read at start-up, so changing it needs no rebuild.

| mode | behaviour |
|---|---|
| `auto` (default) | integrated if GRC answers `GET /health`, else standalone |
| `standalone` | Red `:8912`, Blue `:8010`. GRC is never called; GRC pages show *Awaiting backend integration* |
| `integrated` | Standards ports: GRC `:8001`, Red `:8002`, Blue `:8003`. GRC calls carry `X-Service-Token` |

URLs, mode and analyst identity can be overridden per browser (Admin → Settings, increment 5.5).

## Structure

```
src/
  app/            shell (sidebar, topbar, palette), router, nav model (single source of pages + SRS IDs)
  config/         runtime config and mode resolution
  design-system/  tokens.css + components (Card, KpiTile, DataTable, Chart, states …)
  api/            red.ts, blue.ts, grc.ts (zod-checked), hooks.ts, ports/ (GRC integration ports)
  shared/         pure derivations used by several pages
  workspaces/     dashboard/ red/ blue/ grc/ admin/   (independent; import only design-system, api, shared)
tests/            unit tests; nav.test.ts fails if any mandatory SRS feature has no page
```

## Rules the code follows

- **Real data only.** Every figure comes from a live response checked against a schema. A missing
  service shows *service down*, missing data shows *empty*, and a feature without a backend shows
  *Awaiting backend integration* together with its port name. Fixture data is badged *Fixture*.
- **No invented endpoints.** GRC endpoints are limited to those the Shared Technical Standards
  document (API-01, API-03R, EX-01, `/health`). Every M08–M12 feature goes through a named
  port in `src/api/ports/registry.ts`, to be bound to GRC's `openapi.yaml` when it is published.
- **Outward actions are confirmed.** Starting a campaign, ingesting logs, and approving or
  rejecting containment each open a confirmation dialog.

## Increments

| | scope | status |
|---|---|---|
| 5.1 | scaffold, design system, shell, Main Dashboard | done |
| 5.2 | Red Team workspace (8 pages, Finding/PoC contract types, SARIF export) | done |
| 5.3 | Blue Team workspace (8 pages, XAI drawer, guarded SOAR actions) | done |
| 5.4 | GRC workspace (12 pages on typed ports, BIA validator, EX-01) | done |
| 5.5 | Administration (7 pages: assets, roles, AI governance, LLM, health, audit, settings) | done |
