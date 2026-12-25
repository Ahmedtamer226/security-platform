"""M03-03 chain discovery: seed interacting chain links from the recon surface.

Proves the honesty-critical shape of the seed -- an auth-bypass *entry* link that grants the
session and a broken-access-control link that *consumes* it -- and that the pair is a genuine
dataflow chain the stage composes with no legitimate login. No socket is opened here; the
links are verified live by the R1 gate (exercised by ``red/lab/chain_attack.py``)."""

from __future__ import annotations

from red_team.chain_discovery import discover_chain_links
from red_team.models.poc import ReplayResult
from red_team.orchestrator.chain_stage import has_dataflow, verify_chains
from tests.unit.test_chain_stage import _Outcome, _Spy
from tests.unit.test_orchestrator_hypotheses import make_asm

LOGIN = {
    "id": "ep-001",
    "url": "http://juice-shop.lab:3000/rest/user/login",
    "method": "POST",
    "source": "har",
}
USERS = {
    "id": "ep-002",
    "url": "http://juice-shop.lab:3000/api/Users",
    "method": "GET",
    "source": "crawl",
}
SESSION = {"auth_type": "jwt", "login_endpoint": "ep-001", "token_location": "header:Authorization"}


def _asm(endpoints, session=SESSION):
    return make_asm(endpoints, session=session)


def test_discovery_seeds_an_entry_link_and_a_bac_consumer() -> None:
    links = discover_chain_links(_asm([LOGIN, USERS]))
    assert [link.name for link in links] == ["sqli_login", "bac_users"]

    entry, bac = links
    # the entry weakness needs nothing and yields the session token itself
    assert entry.requires == frozenset() and entry.grants == frozenset({"token"})
    assert entry.technique == "sqli.auth_bypass"
    assert "token" in entry.step.extract  # it extracts the token for the next link
    # the BAC weakness consumes that token and is the terminal, cross-account proof
    assert bac.requires == frozenset({"token"}) and bac.grants == frozenset({"all_accounts"})
    assert bac.evidence_type == "cross_account"
    assert "{{cap:token}}" in bac.step.headers["Authorization"]


def test_the_seeded_pair_is_a_genuine_dataflow_chain() -> None:
    links = discover_chain_links(_asm([LOGIN, USERS]))
    # the BAC link requires a capability the empty initial set lacks -> genuine interaction
    assert has_dataflow(links, initial=frozenset()) is True

    # and the stage composes it with no legitimate login (entry link is s1)
    spy = _Spy(_Outcome(ReplayResult.INCONCLUSIVE))
    verify_chains(
        links,
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        exercise_run_id="2b1f9d6e-3c4a-4f5b-8a7c-9d0e1f2a3b4c",
        login=None,
        control_url="http://juice-shop.lab:3000/rest/products",
        verify_chain=spy,
        initial=frozenset(),
    )
    assert len(spy.calls) == 1
    steps = spy.calls[0].model_dump()["steps"]
    assert len(steps) == 2 and steps[0]["step_id"] == "s1"
    assert "{{s1.token}}" in steps[1]["headers"]["Authorization"]


def test_no_login_endpoint_yields_no_chain() -> None:
    # session with no auth -> no login spec -> nothing to open a chain with
    assert discover_chain_links(_asm([USERS], session=None)) == []


def test_no_privileged_collection_yields_no_chain() -> None:
    # a login but no user/account collection in scope -> no interacting chain to hypothesise
    search = {
        "id": "ep-003",
        "url": "http://juice-shop.lab:3000/rest/products/search",
        "method": "GET",
        "source": "crawl",
    }
    assert discover_chain_links(_asm([LOGIN, search])) == []
