import pytest

from app.modules.risk_engine import scoring
from app.modules.risk_engine.cvss import base_score, roundup, severity


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # reflected XSS
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss31_base_scores(vector: str, expected: float) -> None:
    assert base_score(vector) == expected


def test_roundup_avoids_float_artifacts() -> None:
    assert roundup(4.000000001) == 4.0
    assert roundup(4.02) == 4.1


def test_severity_bands() -> None:
    assert [severity(s) for s in (0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        "none",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
    ]


def test_inherent_risk_is_reproducible_and_documented() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    first = scoring.inherent_from_finding(2, 6.1, vector)
    assert first == scoring.inherent_from_finding(2, 6.1, vector)
    # CVSS 6.1 -> level 3, network vector +1 -> 4; tier 2 -> impact 4; 4 x 4 = 16 (high)
    assert (first.likelihood, first.impact, first.score, first.rating) == (4, 4, 16, "high")


def test_more_critical_asset_means_more_risk() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    tier1 = scoring.inherent_from_finding(1, 9.8, vector)
    tier4 = scoring.inherent_from_finding(4, 9.8, vector)
    assert tier1.score == 25 and tier1.rating == "critical"
    assert tier4.score == 10


def test_residual_drops_on_containment_and_never_below_one() -> None:
    start = scoring.RiskScore(likelihood=4, impact=4)
    assert scoring.residual_after_containment(start, "block_ip", False).score == 12
    assert scoring.residual_after_containment(start, "virtual_patch", True).score == 4
    floor = scoring.residual_after_containment(scoring.RiskScore(1, 5), "isolate_host", True)
    assert floor.likelihood == 1
    assert scoring.residual_after_containment(start, "none", False) == start


def test_bad_inputs_rejected() -> None:
    with pytest.raises(ValueError):
        scoring.impact_for_tier(5)
    with pytest.raises(ValueError):
        scoring.residual_after_containment(scoring.RiskScore(3, 3), "reboot", False)
