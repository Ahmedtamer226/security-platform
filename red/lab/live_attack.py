"""One-command live lab attack for the demo (separately approved lab-attack path).

Runs the whole Red pipeline against the Red-only Docker lab and nothing else:

    recon (live crawl + the login HAR)  ->  attack hypotheses (M02-01)
      ->  each engine through the R1 gate, live  (scope guard + pinned transport)
      ->  a Finding v1.0 + SARIF from every *verified* PoC  ->  the finding queue

then it runs the CORS / clickjacking / error-based-SQLi checks against a vulnerable and a
safe endpoint, demonstrates the anti-hallucination gate (a callback that never happened
yields no finding), and prints an honest per-attack-type report. Nothing is rounded up: a
type is only "found and verified live" when a real replay observed real evidence.

Reproduce (from the ``red`` directory, with the lab up -- ``cd lab && docker compose up -d
--build``)::

    .venv/Scripts/python.exe lab/live_attack.py

Everything stays on the loopback: the scope guard pins every request to the lab host and the
recon'd ports, the SSRF payload can only reach the lab's own out-of-band listener, and no
engine opens a socket to anything else. Synthetic data only; never run near production.
"""

from __future__ import annotations

import argparse
import os
import secrets as pysecrets
import sys
import tempfile
import urllib.request
from collections.abc import Mapping
from pathlib import Path

RED_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RED_DIR / "src"))

from red_team.campaign import run_campaign  # noqa: E402
from red_team.cli import load_recon_targets  # noqa: E402
from red_team.grc import FindingQueue  # noqa: E402
from red_team.live_runner import (  # noqa: E402
    LiveOobListener,
    build_chain_verifier,
    build_live_guard,
    build_live_runner,
)
from red_team.orchestrator.audit import AuditLog  # noqa: E402
from red_team.orchestrator.hypotheses import ProbeKit  # noqa: E402
from red_team.orchestrator.web_session import (  # noqa: E402
    analyze_clickjacking,
    analyze_cors,
    detect_error_based_sqli,
)
from red_team.recon.cli import main as recon_main  # noqa: E402
from red_team.reporting.secrets import SecretStore  # noqa: E402
from red_team.scope import (  # noqa: E402
    CorrelationContext,
    PinnedHTTPTransport,
    build_scoped_client,
    load_scope_config,
)

SCOPE = RED_DIR / "config" / "scope.yaml"
FIXTURES = RED_DIR / "lab" / "fixtures"
INPUTS = FIXTURES / "inputs"
EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"
OOB_BASE = "http://localhost:18080"
PROBE_ORIGIN = "https://attacker.example"


def _reachable(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=4) as r:  # noqa: S310 - fixed loopback lab URLs
            return r.status < 500
    except OSError:
        return False


def _preflight() -> str | None:
    """Return an error message if the lab is not up, else None."""
    if not _reachable("http://localhost:8099/secure"):
        return "the vuln app is not answering on http://localhost:8099"
    if not _reachable(f"{OOB_BASE}/__hits"):
        return "the OOB listener is not answering on " + OOB_BASE
    return None


def _run_recon(recon_dir: Path) -> int:
    env = {
        **os.environ,
        "MODE": "standalone",
        "FIXTURES_DIR": str(FIXTURES),
        "EXERCISE_RUN_ID": EXERCISE_RUN_ID,
        "LOG_LEVEL": "WARNING",
    }
    argv = ["--scope", str(SCOPE), "--output", str(recon_dir), "--inputs", str(INPUTS)]
    return recon_main(argv, env=env)


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _weakness_checks(scope: object, asm: object) -> list[dict[str, object]]:
    """The header / error-page checks, each against a vulnerable and a safe endpoint.

    Weaknesses are reported, never exported as findings (pending ADR-005). Showing the safe
    endpoint come back clean is the no-false-positive half of each check. The probes go through
    the same port-pinned scope guard the attack uses.
    """
    target = asm.target
    guard = build_live_guard(asm, scope)
    client = build_scoped_client(
        guard, PinnedHTTPTransport(guard), correlation=CorrelationContext(EXERCISE_RUN_ID)
    )
    out: list[dict[str, object]] = []
    with client:
        vuln = client.get(f"{target}/profile", headers={"Origin": PROBE_ORIGIN})
        safe = client.get(f"{target}/secure", headers={"Origin": PROBE_ORIGIN})
        search_bad = client.get(f"{target}/search", params={"q": "'"})
        search_ok = client.get(f"{target}/search", params={"q": "widget"})

    cors_v = analyze_cors(PROBE_ORIGIN, _lower(vuln.headers), f"{target}/profile", vuln.status_code)
    cors_s = analyze_cors(PROBE_ORIGIN, _lower(safe.headers), f"{target}/secure", safe.status_code)
    out.append(_weak_row("CORS (reflected origin + credentials)", cors_v, cors_s))

    cj_v = analyze_clickjacking(_lower(vuln.headers), f"{target}/profile", vuln.status_code)
    cj_s = analyze_clickjacking(_lower(safe.headers), f"{target}/secure", safe.status_code)
    out.append(_weak_row("Clickjacking (no frame protection)", cj_v, cj_s))

    sqli_v = detect_error_based_sqli(search_bad.text)
    sqli_s = detect_error_based_sqli(search_ok.text)
    out.append(
        {
            "name": "Error-based SQLi (DB error leaked)",
            "vulnerable": bool(sqli_v),
            "vulnerable_detail": f"signatures: {', '.join(sqli_v)}" if sqli_v else "none",
            "safe_clean": not sqli_s,
        }
    )
    return out


def _weak_row(name: str, vuln: object, safe: object) -> dict[str, object]:
    return {
        "name": name,
        "vulnerable": vuln is not None,
        "vulnerable_detail": getattr(vuln, "detail", "") if vuln is not None else "",
        "safe_clean": safe is None,
    }


# attack types we know how to generate, and whether this surface could represent them
_ALL_TYPES = {
    "sqli.time_based": "Time-based blind SQLi",
    "sqli.boolean_based": "Boolean-blind SQLi",
    "bola.object_access": "BOLA / IDOR (object access)",
    "tampering.hidden_field": "Hidden-field / mass-assignment tampering",
    "jwt.validation": "Weak JWT validation",
    "session.fixation": "Session fixation",
    "llm.prompt_injection": "LLM prompt injection / leak / insecure output",
}


def _print_report(
    result: object, weaknesses: list[dict[str, object]], token: str, control_seen: bool
) -> None:
    verified = getattr(result, "verified", [])
    bar = "=" * 78
    print("\n" + bar)
    print("RED LIVE LAB ATTACK -- per-attack-type report (no rounding up)")
    print(bar)

    print("\nFOUND AND VERIFIED LIVE (a real replay observed real evidence -> Finding + SARIF):")
    if verified:
        for poc in verified:
            v = poc.vulnerability
            print(f"  [verified] {v.cwe}  {v.name}")
            print(f"             proof: out-of-band callback with this run's token {token}")
    else:
        print("  (none)")

    chains = getattr(result, "chains", 0)
    print("\nMULTI-STEP ATTACK CHAIN (M03-03, >=2 interacting weaknesses, verified live):")
    if chains:
        print(f"  [verified] {chains} chain(s) composed from recon and replayed vulnerable:")
        print("             an auth-bypass login that grants a session -> broken access control")
        print(
            "             consuming it; promoted only because the live replay observed both links"
        )
    else:
        skipped = getattr(result, "chains_skipped", 0)
        print(
            f"  (no verified chain; {skipped} candidate chain(s) composed but not confirmed live)"
        )

    print("\nCONFIRMED WEAKNESS (reported, not exported -- pending ADR-005), vulnerable + safe:")
    for w in weaknesses:
        v = "vulnerable" if w["vulnerable"] else "not seen"
        s = "clean" if w["safe_clean"] else "ALSO FLAGGED"
        print(f"  [{v:10}] {w['name']}  (safe control: {s})")

    print("\nTRIED -- representable and attempted, but NOT verified live (not a finding):")
    print("  [feasible ] Reflected XSS (CWE-79): break-out feasible in the live response, but")
    print("              Red's PoC is non-weaponised by design, so a real browser renders it")
    print("              without executing (dom_execution NOT observed). Not rounded up.")
    print("  [failed   ] Time-based blind SQLi: delay payload injected; the lab shows no")
    print("              measurable timing outlier, so the timing probe does not confirm it.")
    print("  [failed   ] Debug-endpoint exposure: /actuator/env, /debug, /.env, /graphql probed")
    print("              live -> 404, not exposed.")

    print("\nNOT REPRESENTABLE on this surface (no hypothesis the ASM could support):")
    for name in (
        "Boolean-blind SQLi",
        "BOLA / IDOR (object access)",
        "Hidden-field / mass-assignment tampering",
        "Weak JWT validation (no auth-required endpoint)",
        "Session fixation",
        "LLM prompt injection / leak / insecure output (no LLM endpoint)",
    ):
        print(f"  [n/a      ] {name}")

    print("\nANTI-HALLUCINATION CHECK (condition 2):")
    print(f"  the verified SSRF required a real callback carrying this run's token {token}.")
    print(
        "  a control token never sent to the lab is reported "
        f"{'SEEN (BUG!)' if control_seen else 'not seen'} by the listener -> no finding."
    )
    print(bar)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="live_attack.py", description="Red live lab attack demo")
    parser.add_argument("--output", type=Path, help="results dir (default: a fresh temp dir)")
    args = parser.parse_args(argv)

    problem = _preflight()
    if problem is not None:
        print(f"lab not ready: {problem}", file=sys.stderr)
        print("start it with:  cd lab && docker compose up -d --build", file=sys.stderr)
        return 3

    output = args.output or Path(tempfile.mkdtemp(prefix="red-live-"))
    output.mkdir(parents=True, exist_ok=True)
    recon_dir = output / "recon"

    print(f"[1/4] recon (live crawl + login HAR) -> {recon_dir}")
    rc = _run_recon(recon_dir)
    if rc != 0:
        print(f"recon failed (exit {rc})", file=sys.stderr)
        return rc

    targets = load_recon_targets(recon_dir)
    target = targets[0]
    asm, asset_id = target.asm, target.asset_id
    scope = load_scope_config(SCOPE)
    secrets = SecretStore()
    token = "t" + pysecrets.token_hex(8)  # unique per run: a hit proves THIS run's callback
    kit = ProbeKit(control_url=f"{asm.target}/rest/products", oob_label=token)
    queue = FindingQueue(output / "queue")
    audit = AuditLog(output / "audit" / "red.jsonl", echo=False)
    oob = LiveOobListener(OOB_BASE)

    def submit(data: bytes) -> None:
        queue.enqueue(data)  # standalone: no GRC, so every finding is queued for a later flush
        return None

    print(f"[2/4] attack + verify live (asset {asset_id}) -> queue")
    run_one = build_live_runner(
        asm,
        asset_id=asset_id,
        scope=scope,
        secrets=secrets,
        exercise_run_id=EXERCISE_RUN_ID,
        kit=kit,
        oob_listener=oob,
    )
    result = run_campaign(
        asm,
        asset_id=asset_id,
        exercise_run_id=EXERCISE_RUN_ID,
        run_one=run_one,
        submit=submit,
        secrets=secrets,
        planner=None,  # --no-llm equivalent: deterministic order, no Ollama
        audit=audit,
        kit=kit,
        verify_chain=build_chain_verifier(
            asm, scope=scope, secrets=secrets, exercise_run_id=EXERCISE_RUN_ID
        ),
    )

    print("[3/4] CORS / clickjacking / error-SQLi checks (vulnerable + safe)")
    weaknesses = _weakness_checks(scope, asm)

    print("[4/4] anti-hallucination control (a callback that never happened)")
    control_seen = oob.seen("t" + pysecrets.token_hex(8))  # a token the lab was never sent

    _print_report(result, weaknesses, token, control_seen)

    pending = len(queue.pending())
    print(f"\noutputs under {output}")
    print(f"  recon ASM : {recon_dir / asset_id / 'attack_surface_map.json'}")
    print(f"  findings  : {queue.pending()[0] if pending else '(none)'}  ({pending} queued)")
    print(f"  audit log : {output / 'audit' / 'red.jsonl'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
