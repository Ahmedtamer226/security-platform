"""M03-03 live validation of the *campaign's* chain discovery + stage (separately approved
lab-attack path). Unlike ``chain_attack.py`` (which hand-builds the chain), this exercises the
production path the campaign uses:

    red_team.chain_discovery.discover_chain_links(asm)   # seed links from recon
        -> red_team.orchestrator.chain_stage.verify_chains(login=None, initial=frozenset())
        -> red_team.live_runner.build_chain_verifier(...)   # the unchanged R1 gate, live

So it proves the campaign can *discover* an auth-bypass entry weakness and a broken-access
-control consumer from the surface, compose them into one >=2-weakness chain with no
legitimate login, and verify it live. Nothing is rounded up: a chain is reported verified only
if its replay observed real evidence through the gate. Run inside the red container:

    docker compose --env-file .env.example exec -T red python /app/red/lab/chain_campaign_live.py
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

RED_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RED_DIR / "src"))

from red_team.chain_discovery import discover_chain_links  # noqa: E402
from red_team.live_runner import build_chain_verifier  # noqa: E402
from red_team.models.asm import AttackSurfaceMap  # noqa: E402
from red_team.orchestrator.chain_stage import verify_chains  # noqa: E402
from red_team.orchestrator.hypotheses import ProbeKit  # noqa: E402
from red_team.reporting.secrets import SecretStore  # noqa: E402
from red_team.scope import load_scope_config  # noqa: E402

HOST = "http://juice-shop.lab:3000"
RID = str(uuid.uuid4())
ASSET = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"


def main() -> int:
    asm = AttackSurfaceMap.model_validate(
        {
            "asm_version": "1.0",
            "exercise_run_id": RID,
            "target": HOST,
            "in_scope": True,
            "generated_at": "2026-12-15T00:00:00Z",
            "endpoints": [
                {
                    "id": "ep-001",
                    "url": f"{HOST}/rest/user/login",
                    "method": "POST",
                    "source": "har",
                },
                {"id": "ep-002", "url": f"{HOST}/api/Users", "method": "GET", "source": "crawl"},
            ],
            "forms": [],
            "cookies": [],
            "session": {
                "auth_type": "jwt",
                "login_endpoint": "ep-001",
                "token_location": "header:Authorization",
            },
            "sources_used": ["crawl", "har"],
        }
    )
    kit = ProbeKit(control_url=f"{HOST}/rest/products/search?q=apple")
    scope = load_scope_config(RED_DIR / "config" / "scope.yaml")
    secrets = SecretStore()

    links = discover_chain_links(asm, kit=kit)
    print("=" * 72)
    print("M03-03 live campaign chain  -- target:", HOST, "(discovered from recon)")
    print("=" * 72)
    print("discovered links :", [link.name for link in links])

    verify_chain = build_chain_verifier(asm, scope=scope, secrets=secrets, exercise_run_id=RID)
    stage = verify_chains(
        links,
        asset_id=ASSET,
        exercise_run_id=RID,
        login=None,  # the entry link is the auth-bypass; no legitimate login
        control_url=kit.control_url,
        verify_chain=verify_chain,
        initial=frozenset(),
    )
    print("-" * 72)
    print("verified chains  :", stage.verified)
    print("concatenations   :", stage.concatenations_skipped, "(rejected: not interacting)")
    print("unverified       :", stage.unverified_skipped, "(composed but replay did not confirm)")
    for promoted, chain in stage.findings:
        print("-" * 72)
        print("VERIFIED CHAIN FINDING")
        print("  cwe/name :", promoted.vulnerability.cwe, "--", promoted.vulnerability.name)
        print("  evidence :", promoted.evidence.type)
        for node in chain:
            print(f"    [{node.poc_step_id}] order={node.order}  {node.technique}")
    if stage.verified < 1:
        print("\nNO VERIFIED CHAIN -- the gate held (no finding).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
