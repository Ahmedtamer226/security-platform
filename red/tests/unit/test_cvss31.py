"""CVSS v3.1 calculator (ADR-004 D4, D6).

Sources:
* FIRST CVSS v3.1 Specification: https://www.first.org/cvss/v3.1/specification-document
* FIRST CVSS v3.1 Examples: https://www.first.org/cvss/v3.1/examples
* FIRST reference calculator: https://www.first.org/cvss/calculator/cvsscalc31.js
  (read 2026-12-12; its weights, base equations and roundUp1 are transliterated in
  ``_first_reference_score`` below).
"""

from __future__ import annotations

import itertools
import math
from decimal import Decimal

import pytest

from red_team.models.cvss31 import (
    Severity,
    base_score,
    parse_vector,
    roundup,
    score_matches,
    severity,
)

# ---- published examples ----------------------------------------------------------
# Transcribed from the metric tables of https://www.first.org/cvss/v3.1/examples
# (examples 3-23; the page publishes metric tables, not vector strings, so each
# vector below is built from the table). Examples 1, 2 and 24-31 were not read
# verbatim and are not used.

_AV = {"Network": "N", "Adjacent Network": "A", "Local": "L", "Physical": "P"}
_LH = {"Low": "L", "High": "H"}
_NLH = {"None": "N", "Low": "L", "High": "H"}
_UI = {"None": "N", "Required": "R"}
_S = {"Unchanged": "U", "Changed": "C"}

FIRST_EXAMPLES = [
    # (example, AV, AC, PR, UI, S, C, I, A, published base score)
    ("3 MySQL Stored SQL Injection (CVE-2013-0375)",
     "Network", "Low", "Low", "None", "Changed", "Low", "Low", "None", "6.4"),
    ("4 SSLv3 POODLE (CVE-2014-3566)",
     "Network", "High", "None", "Required", "Unchanged", "Low", "None", "None", "3.1"),
    ("5 VMware Guest to Host Escape (CVE-2012-1516)",
     "Network", "Low", "Low", "None", "Changed", "High", "High", "High", "9.9"),
    ("6 Apache Tomcat XML Parser (CVE-2009-0783)",
     "Local", "Low", "High", "None", "Unchanged", "Low", "Low", "Low", "4.2"),
    ("7 Cisco IOS Arbitrary Command Execution (CVE-2012-0384)",
     "Network", "Low", "High", "None", "Unchanged", "High", "High", "High", "7.2"),
    ("8 Apple iWork Denial of Service (CVE-2015-1098)",
     "Local", "Low", "None", "Required", "Unchanged", "High", "High", "High", "7.8"),
    ("9 OpenSSL Heartbleed (CVE-2014-0160)",
     "Network", "Low", "None", "None", "Unchanged", "High", "None", "None", "7.5"),
    ("10 GNU Bash Shellshock (CVE-2014-6271)",
     "Network", "Low", "None", "None", "Unchanged", "High", "High", "High", "9.8"),
    ("11 DNS Kaminsky Bug (CVE-2008-1447)",
     "Network", "High", "None", "None", "Changed", "None", "High", "None", "6.8"),
    ("12 Sophos Login Screen Bypass (CVE-2014-2005)",
     "Physical", "Low", "None", "None", "Unchanged", "High", "High", "High", "6.8"),
    ("13 Joomla Directory Traversal (CVE-2010-0467)",
     "Network", "Low", "None", "None", "Changed", "Low", "None", "None", "5.8"),
    ("14 Cisco Access Control Bypass (CVE-2012-1342)",
     "Network", "Low", "None", "None", "Changed", "None", "Low", "None", "5.8"),
    ("15 Juniper Proxy ARP Denial of Service (CVE-2013-6014)",
     "Adjacent Network", "Low", "None", "None", "Changed", "High", "None", "High", "9.3"),
    ("16 Cantemo Portal Stored XSS (CVE-2019-7551)",
     "Network", "Low", "Low", "Required", "Changed", "High", "High", "High", "9.0"),
    ("17 Adobe Acrobat Buffer Overflow (CVE-2009-0658)",
     "Local", "Low", "None", "Required", "Unchanged", "High", "High", "High", "7.8"),
    ("18 Microsoft Windows Bluetooth RCE (CVE-2011-1265)",
     "Adjacent Network", "Low", "None", "None", "Unchanged", "High", "High", "High", "8.8"),
    ("19 Apple iOS Security Control Bypass (CVE-2014-2019)",
     "Physical", "Low", "None", "None", "Unchanged", "None", "High", "None", "4.6"),
    ("20 SearchBlox CSRF (CVE-2015-0970)",
     "Network", "Low", "None", "Required", "Unchanged", "High", "High", "High", "8.8"),
    ("21 SSL/TLS MITM (CVE-2014-0224)",
     "Network", "High", "None", "None", "Unchanged", "High", "High", "None", "7.4"),
    ("22 Google Chrome Sandbox Bypass (CVE-2012-5376)",
     "Network", "Low", "None", "Required", "Changed", "High", "High", "High", "9.6"),
    ("23 Google Chrome PDFium JPEG 2000 RCE (CVE-2016-1645)",
     "Network", "Low", "None", "Required", "Unchanged", "High", "High", "High", "8.8"),
]  # fmt: skip


def _vector(av, ac, pr, ui, s, c, i, a) -> str:
    return (
        f"CVSS:3.1/AV:{_AV[av]}/AC:{_LH[ac]}/PR:{_NLH[pr]}/UI:{_UI[ui]}/S:{_S[s]}"
        f"/C:{_NLH[c]}/I:{_NLH[i]}/A:{_NLH[a]}"
    )


@pytest.mark.parametrize(
    ("metrics", "expected"),
    [(row[1:9], row[9]) for row in FIRST_EXAMPLES],
    ids=[row[0] for row in FIRST_EXAMPLES],
)
def test_first_published_examples(metrics, expected: str) -> None:
    score = base_score(_vector(*metrics))
    assert score == Decimal(expected)
    assert str(score) == expected


def test_both_scopes_are_covered_by_published_examples() -> None:
    scopes = {row[5] for row in FIRST_EXAMPLES}
    assert scopes == {"Unchanged", "Changed"}


# ---- the existing PoC fixtures and the Standards' example -------------------------


@pytest.mark.parametrize("name", ["poc_reflected_xss", "poc_chain_idor"])
def test_shared_poc_fixtures_are_consistent(fixture_doc, name: str) -> None:
    vuln = fixture_doc(name)["vulnerability"]
    assert score_matches(vuln["cvss_vector"], vuln["cvss_score"])


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "6.1"),  # poc_reflected_xss
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "6.5"),  # poc_chain_idor, STD 6.1
    ],
)
def test_fixture_vectors(vector: str, expected: str) -> None:
    assert base_score(vector) == Decimal(expected)


# ---- exhaustive agreement with FIRST's reference calculator -----------------------

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"H": 0.44, "L": 0.77},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 6.42, "C": 7.52},
    "CIA": {"N": 0, "L": 0.22, "H": 0.56},
}


def _js_round(x: float) -> int:
    """JavaScript Math.round: half rounds toward +infinity."""
    return math.floor(x + 0.5)


def _first_round_up(value: float) -> float:
    int_input = _js_round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000
    return (math.floor(int_input / 10000) + 1) / 10


def _first_reference_score(av, ac, pr, ui, s, c, i, a) -> float:
    """Float transliteration of the base-score code in FIRST's cvsscalc31.js."""
    iss = 1 - ((1 - _W["CIA"][c]) * (1 - _W["CIA"][i]) * (1 - _W["CIA"][a]))
    if s == "U":
        impact = _W["S"][s] * iss
    else:
        impact = _W["S"][s] * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    exploitability = 8.22 * _W["AV"][av] * _W["AC"][ac] * _W["PR"][s][pr] * _W["UI"][ui]
    if impact <= 0:
        return 0
    if s == "U":
        return _first_round_up(min(exploitability + impact, 10))
    return _first_round_up(min(1.08 * (exploitability + impact), 10))


_ALL_BASE_VECTORS = list(itertools.product("NALP", "LH", "NLH", "NR", "UC", "NLH", "NLH", "NLH"))


def test_every_base_vector_matches_first_reference_calculator() -> None:
    assert len(_ALL_BASE_VECTORS) == 2592
    mismatches = []
    for av, ac, pr, ui, s, c, i, a in _ALL_BASE_VECTORS:
        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        ours = base_score(vector)
        reference = Decimal(str(_first_reference_score(av, ac, pr, ui, s, c, i, a)))
        if ours != reference:
            mismatches.append((vector, ours, reference))
    assert mismatches == []


# ---- boundaries ---------------------------------------------------------------------


@pytest.mark.parametrize("scope", ["U", "C"])
def test_no_impact_scores_zero(scope: str) -> None:
    assert base_score(f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:{scope}/C:N/I:N/A:N") == Decimal("0.0")


def test_score_is_capped_at_ten() -> None:
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == Decimal("10.0")


def test_scope_changed_uses_changed_privilege_weights() -> None:
    # PR:L weighs 0.62 under Scope Unchanged and 0.68 under Changed (s.7.4).
    unchanged = base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
    changed = base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N")
    assert (unchanged, changed) == (Decimal("5.4"), Decimal("6.4"))


def test_every_score_has_exactly_one_decimal() -> None:
    for parts in _ALL_BASE_VECTORS[::37]:
        av, ac, pr, ui, s, c, i, a = parts
        score = base_score(f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}")
        assert score.as_tuple().exponent == -1
        assert Decimal("0.0") <= score <= Decimal("10.0")


# ---- Appendix A Roundup -----------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4.0", "4.0"),  # already one decimal: unchanged
        ("4.02", "4.1"),  # rounds up, never down
        ("4.000001", "4.0"),  # below the fifth decimal: treated as 4.0
        ("4.00001", "4.1"),  # at the fifth decimal: rounds up
        ("1.200003", "1.2"),  # 120000.3 rounds to 120000, a multiple of 10000
        ("0.30000000000000004", "0.3"),  # binary-float artefact of 0.1 + 0.2
        ("9.99", "10.0"),
        ("0", "0.0"),
    ],
)
def test_roundup(value: str, expected: str) -> None:
    result = roundup(Decimal(value))
    assert result == Decimal(expected)
    assert result.as_tuple().exponent == -1


def test_naive_ceiling_on_floats_would_be_wrong() -> None:
    # Why Appendix A exists: ceil(x * 10) / 10 turns 0.1 + 0.2 into 0.4.
    assert math.ceil((0.1 + 0.2) * 10) / 10 == 0.4
    assert roundup(Decimal(repr(0.1 + 0.2))) == Decimal("0.3")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4.000005", "4.1"),  # 400000.5 -> 400001 (half up, as Math.round) -> rounds up
        ("4.0000049", "4.0"),  # 400000.49 -> 400000 -> exact tenth
    ],
)
def test_roundup_pre_rounding_is_half_up_like_math_round(value: str, expected: str) -> None:
    assert roundup(Decimal(value)) == Decimal(expected)
    assert _first_round_up(float(value)) == float(expected)


# ---- section 5 severity -----------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        ("0.0", Severity.NONE),
        ("0.1", Severity.LOW),
        ("3.9", Severity.LOW),
        ("4.0", Severity.MEDIUM),
        ("6.9", Severity.MEDIUM),
        ("7.0", Severity.HIGH),
        ("8.9", Severity.HIGH),
        ("9.0", Severity.CRITICAL),
        ("10.0", Severity.CRITICAL),
    ],
)
def test_severity_band_edges(score: str, expected: Severity) -> None:
    assert severity(Decimal(score)) is expected
    assert severity(float(score)) is expected


def test_severity_accepts_integers() -> None:
    assert severity(0) is Severity.NONE
    assert severity(10) is Severity.CRITICAL


@pytest.mark.parametrize("bad", [-0.1, 10.1, 6.15, Decimal("NaN"), Decimal("Infinity")])
def test_severity_rejects_out_of_range_or_extra_decimals(bad) -> None:
    with pytest.raises(ValueError):
        severity(bad)


@pytest.mark.parametrize("bad", ["6.1", None, True])
def test_severity_rejects_non_numbers(bad) -> None:
    with pytest.raises(TypeError):
        severity(bad)


# ---- D4 comparison ------------------------------------------------------------------


def test_score_matches_compares_by_decimal_not_float() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    assert score_matches(vector, 6.5)
    assert score_matches(vector, Decimal("6.5"))
    assert not score_matches(vector, 6.4)
    assert not score_matches(vector, 6.6)


def test_score_matches_rejects_more_than_one_decimal() -> None:
    with pytest.raises(ValueError):
        score_matches("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.50001)


# ---- vector parsing -----------------------------------------------------------------


def test_parse_vector_returns_all_base_metrics() -> None:
    assert parse_vector("CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H") == {
        "AV": "A",
        "AC": "H",
        "PR": "L",
        "UI": "R",
        "S": "C",
        "C": "L",
        "I": "N",
        "A": "H",
    }


@pytest.mark.parametrize(
    "bad",
    [
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # other version
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no prefix
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H",  # wrong order
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",  # temporal metric
        "cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",  # lower case
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unknown value
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n",  # trailing newline
        " CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # leading space
        "",
    ],
)
def test_parse_vector_rejects_malformed(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_vector(bad)
    with pytest.raises(ValueError):
        base_score(bad)


@pytest.mark.parametrize("bad", [None, 6.1, b"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_parse_vector_rejects_non_strings(bad) -> None:
    with pytest.raises(TypeError):
        parse_vector(bad)
