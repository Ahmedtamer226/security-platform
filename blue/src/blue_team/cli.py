"""Command line: ``python -m blue_team <command>``.

Commands:

* ``generate-samples`` - write synthetic lab logs + ground truth (default ``samples/``)
* ``train``            - train the detector reproducibly -> ``models/blue_rf.joblib``
* ``evaluate``         - confusion matrix + threshold sweep -> ``reports/``
* ``run``              - process a log directory once and print the incidents
* ``demo``             - the full Blue story for the live demo / video, step by step
* ``serve``            - start the HTTP API and SOC workbench (needs fastapi + uvicorn)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from blue_team.config import BLUE_ROOT, load_settings
from blue_team.model_store import DEFAULT_MODEL_PATH, get_model, train_and_save


def _table(recs) -> str:
    rows = [("ASSET", "TIER", "DETECTION", "ACTION", "STATUS", "MTTD", "MTTC", "MTTR")]
    for r in recs:
        k = r.to_json()["kpis"]
        rows.append((r.asset_hostname or "-", str(r.asset_tier), " + ".join(a.source for a in r.alerts)[:28],
                     (r.intent.describe() if r.intent else "none")[:52], r.status,
                     *(str(k[x]) if k[x] is not None else "-" for x in ("mttd_sec", "mttc_sec", "mttr_sec"))))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)) for row in rows)


def cmd_generate(args) -> int:
    from blue_team.samples import generate_scenario, write_scenario

    from datetime import UTC, datetime, timedelta

    start = None
    if args.start == "now":
        # Live-looking logs for the integrated lab: the hour that just ended.
        start = (datetime.now(UTC) - timedelta(hours=1)).replace(microsecond=0)
    elif args.start:
        start = datetime.fromisoformat(args.start.replace("Z", "+00:00"))
    attacks = ("A1", "A2", "A3", "A4", "A6") if args.no_web else ("A1", "A2", "A3", "A4", "A5", "A6")
    sc = generate_scenario(args.seed, start, variant=args.variant, attacks=attacks)
    write_scenario(sc, Path(args.out))
    print(f"wrote {sum(len(v) for v in sc.lines.values())} log lines and ground truth to {args.out}")
    return 0


def cmd_train(args) -> int:
    m = train_and_save(Path(args.model), args.scenarios)
    print(f"trained {m.version} on {len(m.features)} features -> {args.model}")
    return 0


def cmd_evaluate(args) -> int:
    from blue_team.evaluation.confusion import evaluate, write_report

    m = get_model(Path(args.model))
    # Report the detector as the service runs it: the configured threshold.
    m.threshold = args.threshold if args.threshold is not None else float(
        # Offline: it also runs while the image is built, where no MODE is set.
        load_settings(env={**os.environ, "MODE": os.environ.get("MODE") or "standalone"})
        .detection.get("ml_threshold", m.threshold))
    res = evaluate(m, args.scenarios)
    for p in write_report(res, Path(args.out)):
        print("wrote", p)
    for name in ("rules", "ml", "hybrid"):
        print(name.ljust(7), json.dumps(res[name]))
    return 0


def _service(args):
    from blue_team.service import BlueService

    os.environ.setdefault("MODE", "standalone")
    settings = load_settings()
    if getattr(args, "state", None):
        settings.state_dir = Path(args.state)
        settings.containment_file = settings.state_dir / "containment.json"
    return BlueService(settings, get_model(Path(args.model)))


def cmd_run(args) -> int:
    svc = _service(args)
    recs = svc.process_directory(Path(args.logs) if args.logs else None, year=args.year)
    print(json.dumps(svc.ingest_report.as_dict()))
    print(_table(recs))
    return 0


def cmd_requeue(args) -> int:
    """Put dead-lettered GRC messages back in the outbox; the running service sends them."""
    from blue_team.integration.grc_client import HttpGrc

    state = Path(os.environ.get("BLUE_STATE_DIR") or BLUE_ROOT / "state")
    n = HttpGrc("http://unused", "", state / "outbox.jsonl").requeue_dead_letters()
    print(f"requeued {n} message(s) from {state}")
    return 0


def cmd_demo(args) -> int:
    """The Blue part of the Purple demo, printed step by step."""
    from blue_team.samples import generate_scenario, write_scenario

    logs = Path(args.logs)
    if not (logs / "windows_security.jsonl").is_file():
        write_scenario(generate_scenario(7), logs)
    svc = _service(args)
    say = lambda t: print(f"\n=== {t} ===")  # noqa: E731
    say("1. Ingest + normalize (M05)")
    recs = svc.process_directory(logs, year=2026)
    print(json.dumps(svc.ingest_report.as_dict()))
    say("2. Detections with XAI (M06) and the safety gate decision (M07-02/03)")
    print(_table(recs))
    for r in recs:
        print(f"\n- {r.primary.name} on {r.asset_hostname}: {r.primary.xai['summary'][:300]}")
        print(f"  gate: {r.gate.decision.value if r.gate else '-'} ({r.gate.reason if r.gate else r.plan_note})")
    web = next((r for r in recs if r.intent and r.intent.action.value == "virtual_patch"), None)
    if web:
        say("3. Retest Red's PoCs BEFORE the virtual patch (M07-04)")
        print([h["detail"] for h in svc.retest(web.incident_id).history if h["action"].startswith("poc_")])
        say("4. Human approval of the tier-2 virtual patch by soc-analyst-01")
        svc.approve(web.incident_id, "soc-analyst-01")
        print(web.status, [d.detail for d in web.driver_results])
        say("5. Retest AFTER the patch")
        r = svc.retest(web.incident_id)
        print([h["detail"] for h in r.history if h["action"].startswith("poc_")][-len(r.related_finding_ids):])
    for r in recs:
        if r.status == "pending_approval" and r.primary.source == "R-AUTH-001":
            say("6. Human approval of isolating the spraying workstation (protects tier-1 DC)")
            svc.approve(r.incident_id, "soc-analyst-01")
    for r in recs:
        if r.status == "pending_approval" and r.primary.low_confidence:
            say("7. Low-confidence ML alert (E02): the analyst reviews it and rejects it as a false positive")
            svc.reject(r.incident_id, "soc-analyst-01", "normal DNS activity, not tunneling")
            print(r.primary.name, "->", r.status)
    for r in recs:
        if r.status == "executed" and r.resolved_at is None:
            svc.resolve(r.incident_id, "soc-analyst-01", "host re-imaged in the lab, verified clean")
    say("8. Final state and KPIs sent to GRC (API-04)")
    print(_table(recs))
    print(f"\ncontainment.json revision {svc.lab_proxy.read()['revision']}; state in {svc.state}")
    return 0


def cmd_serve(args) -> int:
    try:
        import uvicorn
    except ImportError:
        print("install the service extras: pip install -e '.[service]'", file=sys.stderr)
        return 2
    from blue_team.api import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="blue_team", description="CNC 411 Blue Team service")
    p.add_argument("--model", default=str(DEFAULT_MODEL_PATH))
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate-samples")
    g.add_argument("--out", default=str(BLUE_ROOT / "samples"))
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--variant", type=int, default=0)
    g.add_argument("--no-web", action="store_true",
                   help="leave out the synthetic web attack (in the integrated lab Red's real traffic is used)")
    g.add_argument("--start", help="'now' (last hour) or a UTC timestamp; default 2026-12-15T10:00:00Z")
    t = sub.add_parser("train")
    t.add_argument("--scenarios", type=int, default=24)
    e = sub.add_parser("evaluate")
    e.add_argument("--out", default=str(BLUE_ROOT / "reports"))
    e.add_argument("--scenarios", type=int, default=10)
    e.add_argument("--threshold", type=float)
    r = sub.add_parser("run")
    r.add_argument("--logs")
    r.add_argument("--year", type=int)
    r.add_argument("--state")
    d = sub.add_parser("demo")
    d.add_argument("--logs", default=str(BLUE_ROOT / "samples"))
    d.add_argument("--state", default=str(BLUE_ROOT / "state" / "demo"))
    sub.add_parser("requeue", help="resend dead-lettered GRC messages")
    s = sub.add_parser("serve")
    s.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container; host port binds 127.0.0.1
    s.add_argument("--port", type=int, default=8000)
    args = p.parse_args(argv)
    return {"generate-samples": cmd_generate, "train": cmd_train, "evaluate": cmd_evaluate, "run": cmd_run,
            "demo": cmd_demo, "serve": cmd_serve, "requeue": cmd_requeue}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
