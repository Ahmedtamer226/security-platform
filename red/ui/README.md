# Red Operator Console

A thin, self-contained console for the demo: it shows one campaign run and its operator
audit trail. Single HTML file, no build and no server, no external resources — open it and
it works offline.

```bash
# just open it
start red/ui/console.html        # Windows
# or: xdg-open / open red/ui/console.html
```

It opens on an authentic **sample** run (a real XSS verified and posted; two weaknesses
recorded, not exported). To show a live run, load Red's own outputs with the two file
pickers:

- **campaign_run.json** — written by `python -m red_team ... --output <dir>`;
- **audit red.jsonl** — the operator audit log from the same `--output <dir>` (`audit/red.jsonl`).

What it shows:

- KPI tiles: assets, verified, posted, queued, rejected, weaknesses;
- per-asset outcomes (plan source, and each count);
- the operator audit trail (M01-06): one line per action, with its result and the fields
  that action carries — never a token or a payload (the audit log scrubs those).

It renders light or dark to match the operating system. It is a viewer only: it reads Red's
JSON, it does not run anything or talk to any service.
