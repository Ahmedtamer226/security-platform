"""M01-01: one synthetic organisation. Blue's hosts must be assets in GRC's registry."""

from __future__ import annotations

import json

from blue_team.integration.assets import AssetRegistry
from blue_team.samples import DC, GATEWAY, WEB01, WORKSTATIONS

from ..conftest import BLUE_ROOT, SHARED_FIXTURES

GRC = json.loads((SHARED_FIXTURES / "grc" / "assets.json").read_text(encoding="utf-8"))["assets"]
REGISTRY = AssetRegistry.from_payload(GRC)


def test_blue_fixture_is_a_view_of_the_grc_registry():
    by_id = {a["asset_id"]: a for a in GRC}
    for mine in json.loads((BLUE_ROOT / "fixtures" / "api01_assets.json").read_text(encoding="utf-8")):
        assert mine == {k: by_id[mine["asset_id"]][k] for k in mine}


def test_every_host_in_the_telemetry_resolves_in_grc():
    for name, ip in [DC, WEB01, GATEWAY, *WORKSTATIONS]:
        asset = REGISTRY.find(name)
        assert asset is not None and asset.ip == ip and REGISTRY.find(ip) is asset
    for name in ("juice-shop.lab", "flask-lab.lab"):
        assert REGISTRY.find(name).hostname == name


def test_red_findings_point_at_registered_assets():
    known = {a["asset_id"] for a in GRC}
    for path in (SHARED_FIXTURES / "red").glob("poc_*.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["asset_id"] in known


def test_registry_size_follows_the_shared_standard():
    assert 10 <= len(GRC) <= 15 and {a["criticality_tier"] for a in GRC} == {1, 2, 3, 4}
