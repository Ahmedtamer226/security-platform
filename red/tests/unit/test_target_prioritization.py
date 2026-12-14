"""M02-01 target prioritisation: API-01 asset profiles -> scoped, ranked target plan.

Synthetic assets only (``tests/fixtures/api01_assets.json``); the scope guard uses the
synthetic DNS table, and ``conftest._no_network`` blocks every real socket.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from red_team.recon.targets import (
    AssetProfile,
    TargetPlan,
    TargetSkipReason,
    load_asset_profiles,
    parse_asset_profiles,
    rank_targets,
)
from red_team.scope import ScopeGuard, ScopeReason
from tests.conftest import RED_FIXTURE_DIR

JUICE = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"
FLASK = "31e37c5f-5e9f-44e7-a337-0be9271ea6f0"
LOCAL = "c8cbf0cb-6544-4b4d-8837-0d7dffb125ff"
LAB_IP = "ac6588b1-426e-437c-bf57-621a1ae1c122"
UNLISTED = "9b897702-3027-46cf-a354-f5391ade7d51"
PUBLIC = "707a9bfd-6c6b-4938-a1bb-161a418fdb09"
METADATA = "70744956-b4c4-489e-a245-685a588b61c3"


def _asset(**overrides: Any) -> dict[str, Any]:
    base = {
        "asset_id": JUICE,
        "hostname": "juice-shop.lab",
        "ip_or_url": "http://juice-shop.lab:3000",
        "criticality_tier": 2,
        "mtd_minutes": 240,
        "rpo_minutes": 60,
        "applicable_standards": ["ISO-27001"],
    }
    return base | overrides


def _ids(plan: TargetPlan) -> list[str]:
    return [str(t.asset.asset_id) for t in plan.targets]


@pytest.fixture
def assets(fixture_doc) -> list[AssetProfile]:
    return parse_asset_profiles(fixture_doc("api01_assets"))


# ---- the plan from the synthetic API-01 fixture ---------------------------------------


def test_fixture_plan_order_and_skips(assets, guard: ScopeGuard) -> None:
    plan = rank_targets(assets, guard)
    # tier 1 first; within tier 2 more standards first (juice-shop 2 > localhost 1)
    assert _ids(plan) == [FLASK, JUICE, LOCAL]
    assert [t.rank for t in plan.targets] == [1, 2, 3]
    assert {str(s.asset.asset_id): s.reason for s in plan.skipped} == {
        LAB_IP: TargetSkipReason.NO_TARGET_URL,  # bare "172.20.0.11": no scheme invented
        UNLISTED: ScopeReason.HOST_NOT_ALLOWLISTED,
        PUBLIC: ScopeReason.HOST_NOT_ALLOWLISTED,
        METADATA: ScopeReason.IP_HARD_DENIED,
    }


def test_out_of_scope_assets_are_never_ranked_even_at_tier_1(assets, guard) -> None:
    """Rule 7: a GRC asset profile does not grant scope; only the allowlist does."""
    plan = rank_targets(assets, guard)
    ranked = set(_ids(plan))
    for skipped in plan.skipped:
        assert str(skipped.asset.asset_id) not in ranked
    assert (
        next(s for s in plan.skipped if str(s.asset.asset_id) == UNLISTED).asset.criticality_tier
        == 1
    )


def test_every_ranked_target_passes_the_guard(assets, guard) -> None:
    for target in rank_targets(assets, guard).targets:
        assert guard.is_in_scope(target.target_url)


def test_load_from_file_equals_parse(fixture_doc, guard) -> None:
    from_file = load_asset_profiles(RED_FIXTURE_DIR / "api01_assets.json")
    assert from_file == parse_asset_profiles(fixture_doc("api01_assets"))


def test_input_order_does_not_change_the_plan(assets, guard) -> None:
    expected = rank_targets(assets, guard)
    for order in (assets, assets[::-1]):
        for shift in range(len(order)):
            rotated = list(order[shift:]) + list(order[:shift])
            assert rank_targets(rotated, guard) == expected


def test_empty_profile_list_gives_an_empty_plan(guard) -> None:
    assert rank_targets(parse_asset_profiles([]), guard) == TargetPlan((), ())


# ---- ranking rules --------------------------------------------------------------------


def _plan_ids(guard, *docs: dict[str, Any]) -> list[str]:
    return _ids(rank_targets(parse_asset_profiles(list(docs)), guard))


def test_tier_outranks_regulatory_exposure(guard) -> None:
    many = _asset(asset_id=JUICE, criticality_tier=2, applicable_standards=["A", "B", "C", "D"])
    few = _asset(
        asset_id=FLASK,
        ip_or_url="http://flask-lab.lab:5000",
        criticality_tier=1,
        applicable_standards=[],
    )
    assert _plan_ids(guard, many, few) == [FLASK, JUICE]


def test_exposure_counts_distinct_standards_case_insensitively(guard) -> None:
    # 3 entries but 1 distinct standard, against 2 distinct standards
    dup = _asset(asset_id=JUICE, applicable_standards=["PCI-DSS", "pci-dss", " PCI-DSS "])
    two = _asset(
        asset_id=FLASK,
        ip_or_url="http://flask-lab.lab:5000",
        applicable_standards=["PCI-DSS", "GDPR"],
    )
    plan = rank_targets(parse_asset_profiles([dup, two]), guard)
    assert _ids(plan) == [FLASK, JUICE]
    assert [t.asset.regulatory_exposure for t in plan.targets] == [2, 1]


def test_blank_standards_do_not_count(guard) -> None:
    assert (
        AssetProfile.model_validate(_asset(applicable_standards=["", "  "])).regulatory_exposure
        == 0
    )


def test_lower_mtd_breaks_an_exposure_tie(guard) -> None:
    slow = _asset(asset_id=FLASK, mtd_minutes=600)
    fast = _asset(asset_id=JUICE, ip_or_url="http://flask-lab.lab:5000", mtd_minutes=30)
    assert _plan_ids(guard, slow, fast) == [JUICE, FLASK]


def test_asset_id_breaks_a_full_tie_deterministically(guard) -> None:
    a = _asset(asset_id=LOCAL)  # c8cb...
    b = _asset(asset_id=FLASK)  # 31e3... sorts first
    assert _plan_ids(guard, a, b) == [FLASK, LOCAL]
    assert _plan_ids(guard, b, a) == [FLASK, LOCAL]


def test_sort_key_explains_the_rank(assets, guard) -> None:
    first = rank_targets(assets, guard).targets[0]
    assert first.sort_key == (1, -3, 60, FLASK)


# ---- target URL -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip_or_url", "url"),
    [
        ("http://juice-shop.lab:3000", "http://juice-shop.lab:3000"),
        ("HTTPS://juice-shop.lab/", "HTTPS://juice-shop.lab/"),
        ("http://172.20.0.11:5000/", "http://172.20.0.11:5000/"),
        ("http://[::1]:8080", "http://[::1]:8080"),
        ("ftp://juice-shop.lab", "ftp://juice-shop.lab"),  # kept; the guard refuses it
        # bare values: no scheme is invented
        ("172.20.0.11", None),
        ("::1", None),
        ("juice-shop.lab", None),
        ("juice-shop.lab:3000", None),
        (" http://juice-shop.lab", None),  # not stripped: not a URL as sent
    ],
)
def test_target_url(ip_or_url: str, url: str | None) -> None:
    assert AssetProfile.model_validate(_asset(ip_or_url=ip_or_url)).target_url == url


@pytest.mark.parametrize(
    ("ip_or_url", "reason"),
    [
        ("ftp://juice-shop.lab", ScopeReason.SCHEME_NOT_ALLOWED),
        ("http://user:pw@juice-shop.lab", ScopeReason.CREDENTIALS_IN_URL),
        ("http://rebind.lab", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("http://8.8.8.8/", ScopeReason.IP_HARD_DENIED),
        ("http://172.21.0.5/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),  # STD core network
    ],
)
def test_unsafe_target_urls_are_skipped(guard, ip_or_url: str, reason: ScopeReason) -> None:
    plan = rank_targets([AssetProfile.model_validate(_asset(ip_or_url=ip_or_url))], guard)
    assert plan.targets == ()
    assert [s.reason for s in plan.skipped] == [reason]


def test_skip_is_logged_without_the_url(guard, caplog) -> None:
    caplog.set_level("INFO", logger="red_team.recon.targets")
    rank_targets(
        [AssetProfile.model_validate(_asset(ip_or_url="http://public.example/?token=x"))], guard
    )
    text = caplog.text
    assert "target_skipped" in text and "host_not_allowlisted" in text
    assert "token=x" not in text


# ---- API-01 validation ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("criticality_tier", 0),
        ("criticality_tier", 5),
        ("criticality_tier", "2"),
        ("criticality_tier", True),
        ("criticality_tier", 2.0),
        ("mtd_minutes", -1),
        ("rpo_minutes", -1),
        ("asset_id", JUICE.upper()),
        ("asset_id", "not-a-uuid"),
        ("hostname", ""),
        ("ip_or_url", ""),
        ("applicable_standards", "PCI-DSS"),
        ("applicable_standards", [1]),
    ],
)
def test_malformed_asset_rejected(field: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        parse_asset_profiles([_asset(**{field: value})])


def test_unknown_field_rejected() -> None:
    with pytest.raises(ValidationError):
        parse_asset_profiles([_asset(owner="someone")])


@pytest.mark.parametrize("field", ["asset_id", "criticality_tier", "applicable_standards"])
def test_missing_field_rejected(field: str) -> None:
    doc = _asset()
    del doc[field]
    with pytest.raises(ValidationError):
        parse_asset_profiles([doc])


def test_response_must_be_an_array() -> None:
    with pytest.raises(ValidationError):
        parse_asset_profiles(_asset())


def test_duplicate_asset_id_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate asset_id"):
        parse_asset_profiles([_asset(), _asset(hostname="other.lab")])


def test_load_rejects_malformed_json(tmp_path: Path) -> None:
    bad = tmp_path / "assets.json"
    bad.write_text("[{", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_asset_profiles(bad)


def test_parse_does_not_mutate_input(fixture_doc) -> None:
    doc = fixture_doc("api01_assets")
    before = copy.deepcopy(doc)
    parse_asset_profiles(doc)
    assert doc == before


@pytest.mark.parametrize("bare", ["172.20.0.11", "::1", "juice-shop.lab", "localhost:8080"])
def test_bare_ip_or_url_is_skipped_without_a_scope_lookup(guard, bare: str) -> None:
    """Valid in API-01, but no URL to test: skipped, never guessed, never resolved."""

    class FailingGuard:
        def check(self, url: str):  # pragma: no cover - must not be called
            raise AssertionError(f"guard consulted for {url!r}")

    asset = AssetProfile.model_validate(_asset(ip_or_url=bare))
    plan = rank_targets([asset], FailingGuard())  # type: ignore[arg-type]
    assert plan.targets == ()
    [skip] = plan.skipped
    assert skip.reason is TargetSkipReason.NO_TARGET_URL
    assert skip.target_url is None
