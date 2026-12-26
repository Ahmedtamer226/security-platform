"""Phase 2: pluggable methodologies and SPOF analysis (pure logic, no web framework)."""

import json

import pytest

from app.modules.risk_engine import methodologies as m
from app.modules.risk_engine import spof
from tests.conftest import REPO_ROOT

XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # 6.1
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
LOCAL = "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"  # local, low


def juice(**overrides) -> m.RiskContext:
    base = dict(
        criticality_tier=2,
        cvss_score=6.1,
        cvss_vector=XSS,
        asset_type="web_application",
        department="Sales",
        applicable_standards=("ISO-27001", "PCI-DSS", "GDPR"),
        spof_dependents=0,
    )
    base.update(overrides)
    return m.RiskContext(**base)


def test_registry_has_every_named_method_and_iso_default() -> None:
    assert set(m.REGISTRY) == {
        "iso27005_inspired_v1",
        "nist800_30_inspired_v1",
        "octave_allegro_inspired_v1",
        "cramm_inspired_v1",
        "mehari_inspired_v1",
        "ebios_rm_inspired_v1",
    }
    assert m.DEFAULT_METHODOLOGY == "iso27005_inspired_v1"
    with pytest.raises(ValueError):
        m.get("made_up")


def test_iso_unchanged_from_phase1() -> None:
    a = m.get("iso27005_inspired_v1").assess(juice())
    assert (a.likelihood, a.impact, a.score, a.rating) == (4, 4, 16, "high")


def test_nist_juice_shop() -> None:
    a = m.get("nist800_30_inspired_v1").assess(juice())
    # initiation very high (verified + network), adverse moderate (6.1) -> ceil(4) = high
    assert (a.likelihood, a.impact, a.rating) == (4, 4, "high")
    assert a.explanation["risk_level"] == "high"


def test_nist_critical_rce_on_tier1() -> None:
    a = m.get("nist800_30_inspired_v1").assess(
        juice(criticality_tier=1, cvss_score=9.8, cvss_vector=RCE)
    )
    assert (a.likelihood, a.impact, a.score, a.rating) == (5, 5, 25, "critical")


def test_nist_table_differs_from_iso_thresholds() -> None:
    ctx = juice(criticality_tier=4, cvss_score=3.7, cvss_vector=LOCAL)
    nist = m.get("nist800_30_inspired_v1").assess(ctx)
    assert (nist.likelihood, nist.impact) == (3, 2)
    assert nist.rating == "low"  # table: moderate likelihood x low impact = low
    assert m.get("iso27005_inspired_v1").rating(3, 2) == "medium"  # 6 on ISO thresholds


def test_nist_spof_uplift() -> None:
    plain = m.get("nist800_30_inspired_v1").assess(juice(criticality_tier=3))
    hub = m.get("nist800_30_inspired_v1").assess(juice(criticality_tier=3, spof_dependents=5))
    assert hub.impact == plain.impact + 1


def test_octave_juice_shop_impact_areas() -> None:
    a = m.get("octave_allegro_inspired_v1").assess(juice())
    assert a.explanation["impact_areas"] == {
        "reputation": 3,
        "financial": 3,
        "productivity": 2,
        "fines_legal": 3,
        "safety_health": 1,
    }
    assert a.explanation["relative_risk_score"] == 40
    assert (a.likelihood, a.impact, a.score, a.rating) == (3, 5, 15, "high")


def test_octave_bounds() -> None:
    octave = m.get("octave_allegro_inspired_v1")
    low = octave.assess(
        juice(
            asset_type="linux_server",
            department="IT",
            applicable_standards=(),
            criticality_tier=4,
            cvss_score=3.7,
            cvss_vector=LOCAL,
        )
    )
    assert low.explanation["relative_risk_score"] == 15 and low.impact == 1
    assert low.likelihood == 1
    high = octave.assess(juice(criticality_tier=1, cvss_score=9.8, cvss_vector=RCE))
    assert high.impact == 5 and high.likelihood == 5 and high.rating == "critical"


def test_every_methodology_is_deterministic_and_in_range() -> None:
    for ctx in (juice(), juice(criticality_tier=1, cvss_score=9.8, cvss_vector=RCE)):
        first, second = m.compare(ctx), m.compare(ctx)
        assert first == second
        for item in first:
            assert 1 <= item["likelihood"] <= 5 and 1 <= item["impact"] <= 5
            assert item["score"] == item["likelihood"] * item["impact"]
            assert item["rating"] in {"low", "medium", "high", "critical"}


# ------------------------------------------------------------------------------ SPOF


def _fixture_nodes() -> dict[str, spof.Node]:
    raw = json.loads((REPO_ROOT / "shared/fixtures/grc/assets.json").read_text())["assets"]
    return {
        a["asset_id"]: spof.Node(
            a["asset_id"], a["hostname"], a["criticality_tier"], tuple(a["depends_on"])
        )
        for a in raw
    }


def test_chain_graph() -> None:
    nodes = {
        "a": spof.Node("a", "a", 3, ("b",)),
        "b": spof.Node("b", "b", 2, ("c",)),
        "c": spof.Node("c", "c", 1, ()),
    }
    assert spof.transitive_dependents(nodes)["c"] == {"a", "b"}
    assert spof.articulation_points(nodes) == {"b"}
    report = {r["asset_id"]: r for r in spof.analyse(nodes)}
    assert report["c"]["spof"] and report["c"]["highest_dependent_tier"] == 2
    assert not report["a"]["spof"]


def test_cycle_has_no_articulation_points() -> None:
    nodes = {
        "a": spof.Node("a", "a", 1, ("b",)),
        "b": spof.Node("b", "b", 1, ("c",)),
        "c": spof.Node("c", "c", 1, ("a",)),
    }
    assert spof.articulation_points(nodes) == set()
    assert spof.transitive_dependents(nodes)["a"] == {"b", "c"}


def test_fixture_spof_analysis() -> None:
    report = {r["hostname"]: r for r in spof.analyse(_fixture_nodes())}
    assert report["core-sw01.corp.lab"]["transitive_dependent_count"] == 13
    assert report["core-sw01.corp.lab"]["highest_dependent_tier"] == 1
    assert {h for h, r in report.items() if r["articulation_point"]} == {
        "core-sw01.corp.lab",
        "fw01.corp.lab",
        "flask-lab.lab",
        "dc01.corp.lab",
    }
    assert not report["juice-shop.lab"]["spof"]
    assert report["flask-lab.lab"]["direct_dependents"] and report["flask-lab.lab"]["spof"]
