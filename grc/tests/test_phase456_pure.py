"""Pure tests for Phases 4-6 rules (no FastAPI, database or solver needed)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.modules.approvals import signing
from app.modules.compliance import rules
from app.modules.continuity import aar, bia_rules, breach_rules, sla_scan
from app.modules.treatment.optimizer import (
    Candidate,
    OptimizerError,
    solve,
    solve_exhaustive,
)

NO_CAP = {"r1": 10_000, "r2": 10_000, "r3": 10_000}


# ------------------------------------------------------------------ optimizer
def _prompt_example() -> list[Candidate]:
    # The exact example from the master prompt (section 10.2)
    return [
        Candidate("A", "Treatment A", 2000, 30, "r1"),
        Candidate("B", "Treatment B", 4000, 50, "r2"),
        Candidate("C", "Treatment C", 5000, 60, "r3"),
    ]


def test_prompt_example_selects_b_and_c() -> None:
    result = solve_exhaustive(_prompt_example(), 10_000, NO_CAP)
    assert result.selected == ["B", "C"]
    assert (result.total_cost, result.total_reduction, result.remaining_budget) == (9000, 110, 1000)
    assert "more than the 1000 left" in result.explanations["A"]
    assert result.explanations["B"].startswith("Selected")


def test_mandatory_and_dependency_constraints() -> None:
    c = [
        Candidate("A", "A", 2000, 30, "r1", mandatory=True),
        Candidate("B", "B", 4000, 50, "r2"),
        Candidate("C", "C", 5000, 60, "r3", depends_on=("A",)),
    ]
    result = solve_exhaustive(c, 7000, NO_CAP)
    assert result.selected == ["A", "C"]  # A forced; C needs A; B+C no longer fits
    assert "required by C" in result.explanations["A"]


def test_dependency_not_selected_is_explained() -> None:
    c = [
        Candidate("A", "A", 9000, 1, "r1"),
        Candidate("B", "B", 1000, 40, "r2", depends_on=("A",)),
        Candidate("C", "C", 1000, 5, "r3"),
    ]
    result = solve_exhaustive(c, 5000, NO_CAP)
    assert result.selected == ["C"]
    assert "depends on A" in result.explanations["B"]


def test_per_risk_floor_cap() -> None:
    # Two mitigations on one risk with residual score 10: together at most 9 points.
    c = [Candidate("A", "A", 100, 6, "r1"), Candidate("B", "B", 100, 6, "r1")]
    result = solve_exhaustive(c, 1000, {"r1": 9})
    assert len(result.selected) == 1 and result.total_reduction == 6
    rejected = result.rejected[0]
    assert "floor" in result.explanations[rejected]


def test_cheapest_portfolio_among_equal_reductions() -> None:
    c = [Candidate("A", "A", 500, 10, "r1"), Candidate("B", "B", 300, 10, "r2")]
    result = solve_exhaustive(c, 500, NO_CAP)
    assert result.selected == ["B"] and result.remaining_budget == 200


@pytest.mark.parametrize("budget", [-1])
def test_negative_budget_rejected(budget: int) -> None:
    with pytest.raises(OptimizerError):
        solve_exhaustive(_prompt_example(), budget, NO_CAP)


def test_mandatory_over_budget_is_infeasible() -> None:
    with pytest.raises(OptimizerError, match="Mandatory treatments cost 5000"):
        solve_exhaustive([Candidate("A", "A", 5000, 3, "r1", mandatory=True)], 4000, NO_CAP)


def test_pulp_matches_exhaustive() -> None:
    pytest.importorskip("pulp")
    cases = [
        (_prompt_example(), 10_000),
        (
            [
                Candidate(
                    f"T{i}",
                    f"T{i}",
                    700 + 113 * i,
                    3 + (i * 7) % 11,
                    f"r{i % 3 + 1}",
                    depends_on=(f"T{i - 1}",) if i % 4 == 3 else (),
                )
                for i in range(10)
            ],
            4000,
        ),
    ]
    for candidates, budget in cases:
        caps = {"r1": 15, "r2": 15, "r3": 15} if len(candidates) > 3 else NO_CAP
        exact = solve_exhaustive(candidates, budget, caps)
        lp = solve(candidates, budget, caps)
        assert (lp.total_reduction, lp.total_cost) == (exact.total_reduction, exact.total_cost)
        assert lp.solver == "pulp-cbc"


# ------------------------------------------------------------------ BIA
def test_bia_valid_example_from_prompt() -> None:
    assert bia_rules.bia_errors(mtd=240, rto=120, wrt=60, rpo=30) == []


def test_bia_invalid_example_from_prompt() -> None:
    ((pointer, message),) = bia_rules.bia_errors(mtd=240, rto=200, wrt=60, rpo=30)
    assert pointer == "/rto_minutes"
    assert "200 + 60 = 260 > 240" in message


def test_bia_boundary_equal_is_valid() -> None:
    assert bia_rules.bia_errors(mtd=240, rto=180, wrt=60, rpo=0) == []


@pytest.mark.parametrize("rpo", [0, 5, 10_000, 500_000])
def test_rpo_is_independent_of_the_invariant(rpo: int) -> None:
    # RPO larger than MTD is allowed: it measures data loss, not downtime.
    assert bia_rules.bia_errors(mtd=240, rto=120, wrt=60, rpo=rpo) == []


def test_rpo_must_be_non_negative_whole_minutes() -> None:
    assert bia_rules.bia_errors(240, 120, 60, -1)[0][0] == "/rpo_minutes"
    assert bia_rules.bia_errors(240, 120, 60, True)[0][0] == "/rpo_minutes"


def test_impact_class_is_worst_area() -> None:
    ratings = {
        "financial": 2,
        "operational": 2,
        "legal_regulatory": 5,
        "reputational": 1,
        "safety": 1,
    }
    assert bia_rules.impact_class(ratings) == "critical"
    assert bia_rules.impact_class({k: 3 for k in ratings}) == "medium"
    with pytest.raises(ValueError):
        bia_rules.impact_class({"financial": 2})


# ------------------------------------------------------------------ DR sites
@pytest.mark.parametrize(
    "rto, rpo, impact, tier, expected",
    [
        (10 * 24 * 60, 2 * 24 * 60, "low", 4, "cold"),
        (24 * 60, 6 * 60, "medium", 3, "warm"),
        (120, 30, "medium", 3, "hot"),
        (5, 0, "critical", 1, "mirrored"),
        (10 * 24 * 60, 2 * 24 * 60, "low", 1, "hot"),  # tier 1 raises the floor
    ],
)
def test_site_recommendation(rto: int, rpo: int, impact: str, tier: int, expected: str) -> None:
    result = bia_rules.recommend_site(rto, rpo, max(rto, 1) * 2, impact, tier, "very_high")
    assert result["recommended_site"] == expected
    assert result["expected_suitability"] == "meets requirements"
    assert result["budget_gap"] is False


def test_budget_gap_is_reported_not_hidden() -> None:
    result = bia_rules.recommend_site(120, 30, 240, "high", 2, "medium")
    assert result["recommended_site"] == "hot"
    assert result["budget_gap"] is True
    assert result["best_affordable_site"] == "warm"
    assert any("does not cover" in r for r in result["reasons"])
    assert "not vendor costs" in result["basis"]


# ------------------------------------------------------------------ SLA scan
SLA_PAGES = [
    (
        1,
        "1. Availability\nThe Service will be available 99.5% of the time in each calendar "
        "month.\nAvailability excludes scheduled maintenance and force majeure.",
    ),
    (
        2,
        "2. Recovery\nProvider will use commercially reasonable efforts to restore the "
        "Service within 8 hours.\nBackups are taken every 24 hours (recovery point).\n"
        "3. Credits\nService credits up to 10% of the monthly fee are the sole and exclusive "
        "remedy.",
    ),
]


def test_sla_scan_extracts_commitments_with_pages() -> None:
    result = sla_scan.scan(SLA_PAGES)
    (uptime,) = result["uptime_commitments"]
    assert uptime["percent"] == 99.5 and uptime["page"] == 1
    assert uptime["allowed_downtime_minutes_per_30_days"] == 216.0
    assert result["recovery_commitments"][0]["minutes"] == 480
    assert result["recovery_point_commitments"][0]["minutes"] == 1440
    assert result["penalty_clauses"][0]["cap_percent"] == 10


def test_sla_scan_flags_vague_and_one_sided_language_for_legal_review() -> None:
    flags = sla_scan.scan(SLA_PAGES)["flags"]
    vague = [f for f in flags if f["category"] == "vague_language"]
    assert vague and vague[0]["requires_legal_review"] and vague[0]["page"] == 2
    assert "commercially reasonable" in vague[0]["excerpt"]
    assert any(f["category"] == "weakness" for f in flags)  # sole remedy
    assert any(f["category"] == "exclusion" for f in flags)


def test_sla_scan_reports_missing_commitments() -> None:
    result = sla_scan.scan([(1, "This agreement covers hosting services.")])
    missing = [f["message"] for f in result["flags"] if f["category"] == "missing_commitment"]
    assert len(missing) == 4


def test_sla_scan_compares_with_bia() -> None:
    gaps = [
        f
        for f in sla_scan.scan(
            SLA_PAGES, {"rto_minutes": 120, "rpo_minutes": 60, "mtd_minutes": 200}
        )["flags"]
        if f["category"] == "bia_gap"
    ]
    assert len(gaps) == 3  # restore 8h > RTO, backups 24h > RPO, 216 min/month > MTD


# ------------------------------------------------------------------ breach clock
AWARE = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def test_gdpr_72_hours_from_awareness() -> None:
    result = breach_rules.assess(breach_rules.GDPR_RULE, "GDPR", True, "likely", AWARE)
    assert result["status"] == "pending_notification"
    assert result["deadline_at"] == AWARE + timedelta(hours=72)
    assert "Article 33(1)" in result["legal_citation"]["reference"]


def test_gdpr_unlikely_risk_needs_a_determination() -> None:
    result = breach_rules.assess(breach_rules.GDPR_RULE, "GDPR", True, "unlikely", AWARE)
    assert result["status"] == "assessment" and result["deadline_at"] is None
    assert result["provisional_deadline_at"] == AWARE + timedelta(hours=72)


def test_no_personal_data_means_no_clock() -> None:
    result = breach_rules.assess(breach_rules.GDPR_RULE, "GDPR", False, "high", AWARE)
    assert result["status"] == "assessment" and result["deadline_at"] is None


def test_pdpl_without_configured_rule_is_not_guessed() -> None:
    result = breach_rules.assess(None, "EG-PDPL", True, "high", AWARE)
    assert result["status"] == "deadline_unconfigured"
    assert result["deadline_at"] is None


@pytest.mark.parametrize(
    "hours_left, level",
    [(48, "ok"), (20, "warning"), (5, "critical"), (-1, "overdue")],
)
def test_countdown_levels(hours_left: int, level: str) -> None:
    now = AWARE
    clock = breach_rules.countdown(
        now + timedelta(hours=hours_left), now, "pending_notification", None
    )
    assert clock["level"] == level
    assert clock["remaining_seconds"] == hours_left * 3600


def test_countdown_after_notification() -> None:
    deadline = AWARE + timedelta(hours=72)
    assert (
        breach_rules.countdown(deadline, AWARE, "notified", AWARE + timedelta(hours=10))["level"]
        == "met"
    )
    assert (
        breach_rules.countdown(deadline, AWARE, "notified", AWARE + timedelta(hours=80))["level"]
        == "late"
    )


# ------------------------------------------------------------------ compliance rules
def _mapping(**over) -> list:
    base = dict(
        classification="equivalent",
        source_framework="ISO-27001",
        target_framework="NIST-800-53",
        target_framework_of_requirement="NIST-800-53",
        source_text="Access rights shall be reviewed.",
        target_text="Review accounts for compliance with account management.",
        rationale="Both clauses require periodic review of user access rights with "
        "documented outcomes.",
        supporting_evidence=[{"type": "note", "note": "Compared clause texts"}],
    )
    base.update(over)
    return rules.mapping_errors(**base)


@pytest.mark.parametrize("classification", ["equivalent", "overlapping", "partial"])
def test_valid_mappings(classification: str) -> None:
    assert _mapping(classification=classification) == []


def test_framework_specific_mapping_has_no_target() -> None:
    assert (
        _mapping(
            classification="framework_specific",
            target_framework_of_requirement=None,
            target_text=None,
            supporting_evidence=[],
        )
        == []
    )
    assert _mapping(classification="framework_specific")[0][0] == "/target_requirement_id"


def test_missing_evidence_is_rejected() -> None:
    errors = _mapping(supporting_evidence=[])
    assert errors and errors[0][0] == "/supporting_evidence"
    assert "similarity score is not evidence" in errors[0][1]


def test_short_rationale_and_same_framework_rejected() -> None:
    assert _mapping(rationale="similar")[0][0] == "/rationale"
    assert (
        _mapping(target_framework="ISO-27001", target_framework_of_requirement="ISO-27001")[0][0]
        == "/target_framework_id"
    )


def test_target_from_wrong_framework_rejected() -> None:
    assert (
        _mapping(target_framework_of_requirement="PCI-DSS")[0][1]
        == "belongs to a different framework"
    )


def test_implemented_needs_supporting_evidence_and_no_open_findings() -> None:
    policy = [{"type": "policy", "ref": "p1"}]
    assert rules.status_errors("implemented", policy, 0, None, True) == []
    assert rules.status_errors("implemented", [], 0, None, True)[0][0] == "/evidence"
    # risk links are context, not proof
    assert rules.status_errors("implemented", [{"type": "risk", "ref": "r"}], 0, None, True)
    errors = rules.status_errors("implemented", policy, 1, None, True)
    assert "open Red finding" in errors[0][1]


def test_partial_missing_and_not_applicable_need_notes() -> None:
    assert rules.status_errors("partial", [{"type": "document", "ref": None}], 0, None, True)
    assert rules.status_errors("missing", [], 0, None, True)
    assert rules.status_errors("missing", [], 0, "No MFA on admin accounts", True) == []
    assert rules.status_errors("not_assessed", [], 0, None, False)[0][0] == "/status_note"


def test_gap_summary() -> None:
    reqs = (
        [{"applicable": True, "implementation_status": "implemented"}] * 2
        + [{"applicable": True, "implementation_status": "partial"}]
        + [{"applicable": True, "implementation_status": "missing"}]
        + [{"applicable": True, "implementation_status": "not_assessed"}]
        + [{"applicable": False, "implementation_status": "not_assessed"}]
    )
    s = rules.gap_summary(reqs)
    assert (
        s["applicable_requirements"],
        s["implemented"],
        s["partially_implemented"],
        s["missing"],
        s["awaiting_review"],
        s["not_applicable"],
    ) == (5, 2, 1, 1, 1, 1)
    assert s["coverage_percent"] == 50.0  # (2 + 0.5) / 5
    assert s["strict_coverage_percent"] == 40.0
    assert rules.gap_summary([])["coverage_percent"] is None


# ------------------------------------------------------------------ signing
def test_signature_detects_tampering() -> None:
    key = bytes(32)
    payload = {"request_id": "x", "decision": "APPROVED", "rationale": "ok"}
    sig = signing.sign(key, payload)
    assert signing.verify(key, payload, sig)
    assert not signing.verify(key, {**payload, "decision": "REJECTED"}, sig)
    assert not signing.verify(b"\x01" * 32, payload, sig)
    assert signing.content_hash({"b": 1, "a": 2}) == signing.content_hash({"a": 2, "b": 1})


# ------------------------------------------------------------------ AAR
ASSET = "fafa96fe-7dd9-4230-917e-43925ba830d2"
OTHER = "521b2a61-a5b6-436d-85c6-f5a0d1763638"
TARGETS = {
    "source": "test",
    "tiers": {
        "1": {"mttd_sec": 900, "mttc_sec": 3600, "mttr_sec": 14400},
        "2": {"mttd_sec": 1800, "mttc_sec": 7200, "mttr_sec": 28800},
        "3": {"mttd_sec": 3600, "mttc_sec": 14400, "mttr_sec": 86400},
        "4": {"mttd_sec": 14400, "mttc_sec": 43200, "mttr_sec": 172800},
    },
}


def _incident(**over) -> dict:
    base = {
        "incident_id": "i1",
        "asset_id": ASSET,
        "mitre_ids": ["T1190"],
        "containment_action": "virtual_patch",
        "containment_status": "executed",
        "attack_started_at": "2026-12-01T10:00:00Z",
        "detected_at": "2026-12-01T10:20:00Z",
        "contained_at": "2026-12-01T10:50:00Z",
        "resolved_at": "2026-12-01T12:00:00Z",
        "mttd_sec": None,
        "mttc_sec": None,
        "mttr_sec": None,
        "related_finding_ids": ["f1"],
        "poc_retests": [
            {
                "poc_id": "p1",
                "finding_id": "f1",
                "result": "patched",
                "control_check": "passed",
                "retested_at": "2026-12-01T11:00:00Z",
            }
        ],
    }
    base.update(over)
    return base


def _build(incidents: list[dict], findings: list[dict], risks: list[dict] | None = None) -> dict:
    return aar.build(
        exercise={"exercise_run_id": "e1", "name": "Test"},
        incidents=incidents,
        findings=findings,
        assets={
            ASSET: {"hostname": "juice-shop", "criticality_tier": 2},
            OTHER: {"hostname": "wiki", "criticality_tier": 3},
        },
        risks=risks or [],
        sla_targets=TARGETS,
    )


FINDING = {
    "finding_id": "f1",
    "title": "SQL injection",
    "cwe": "CWE-89",
    "severity": "high",
    "asset_id": ASSET,
    "poc_id": "p1",
    "detected_at": "2026-12-01T10:05:00Z",
}


def test_aar_metrics_derived_from_timestamps() -> None:
    report = _build([_incident()], [FINDING])
    (row,) = report["incidents"]
    assert (row["mttd_sec"], row["mttc_sec"], row["mttr_sec"]) == (1200, 1800, 6000)
    assert all(row["sla"][m]["met"] for m in aar.METRICS)  # tier-2 targets
    assert report["containment_effectiveness"]["retests_verified_patched"] == 1
    assert report["recommendations"] == []
    kinds = [e["kind"] for e in report["timeline"]]
    assert kinds == ["attack", "finding", "detection", "containment", "retest", "recovery"]


def test_aar_flags_sla_breach_and_detection_gap_with_evidence() -> None:
    slow = _incident(detected_at="2026-12-01T11:00:00Z")  # MTTD 3600 > 1800
    missed = {**FINDING, "finding_id": "f2", "asset_id": OTHER, "title": "XSS", "cwe": "CWE-79"}
    risk = {
        "risk_id": "r9",
        "asset_id": OTHER,
        "title": "XSS on wiki",
        "residual_score": 12,
        "residual_rating": "high",
        "status": "open",
        "finding_id": "f2",
    }
    report = _build([slow], [FINDING, missed], [risk])
    rules_fired = {r["rule"] for r in report["recommendations"]}
    assert {"sla_detection", "detection_gap", "remaining_risk"} <= rules_fired
    assert all(r["evidence"] for r in report["recommendations"])
    assert report["sla_performance"]["breaches"][0]["actual"] == 3600
    assert report["summary"]["sla_breaches"] == 1
    gap = next(r for r in report["recommendations"] if r["rule"] == "detection_gap")
    assert gap["evidence"] == [{"type": "finding", "id": "f2"}]


def test_aar_unverified_fix_and_failed_containment() -> None:
    bad = _incident(
        containment_status="failed",
        resolved_at=None,
        contained_at=None,
        poc_retests=[
            {
                "poc_id": "p1",
                "finding_id": "f1",
                "result": "exploitable",
                "control_check": "failed",
                "retested_at": "2026-12-01T11:00:00Z",
            }
        ],
    )
    rules_fired = {r["rule"] for r in _build([bad], [FINDING])["recommendations"]}
    assert {"containment_failure", "unresolved", "fix_not_verified"} <= rules_fired
