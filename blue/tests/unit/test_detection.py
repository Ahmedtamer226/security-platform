"""M06-01 rules, M06-02 ML, DEP-02 no-cheating, M06-03 XAI, E02 drift flag."""

from __future__ import annotations

import json

import numpy as np
import pytest

from blue_team.collectors import lab_proxy
from blue_team.detection.dataset import scenario_events
from blue_team.detection.engine import DetectionEngine
from blue_team.detection.features import FEATURES, FORBIDDEN_FEATURE_KEYS, assert_no_correlation_fields, build_windows
from blue_team.detection.ml import DetectorModel, train
from blue_team.detection.rules import payload_kind, run_rules
from blue_team.events import Correlation
from blue_team.samples import generate_scenario
from blue_team.xai.shapley import permutation_shap

EXPECTED_RULE = {"A1": "R-AUTH-001", "A2": "R-AD-002", "A3": "R-NET-003", "A5": "R-WEB-004", "A6": "R-LNX-006"}


@pytest.mark.parametrize("seed,variant", [(7, 0), (8, 1), (9, 0), (21, 1)])
def test_every_rule_attack_is_detected_with_only_attack_evidence(seed, variant):
    sc = generate_scenario(seed, variant=variant)
    hits = run_rules(scenario_events(sc))
    found = {}
    for h in hits:
        labels = {sc.truth.get(e.event_id) for e in h.evidence} - {None}
        assert labels, f"{h.rule_id} fired on benign events only"
        for lab in labels:
            found.setdefault(lab, set()).add(h.rule_id)
    for attack, rule in EXPECTED_RULE.items():
        assert rule in found.get(attack, set()), f"{attack} not detected by {rule}"


def test_no_rule_fires_on_benign_only_days():
    for seed in (500, 501, 502):
        assert run_rules(scenario_events(generate_scenario(seed, attacks=()))) == []


def test_spray_not_hidden_by_a_noisy_user():
    # Seed 9 has a user with 7 typos from the spraying workstation (found during development).
    hits = [h for h in run_rules(scenario_events(generate_scenario(9))) if h.rule_id == "R-AUTH-001"]
    assert hits and hits[0].severity == "critical"  # stage 2: success after the spray


def test_payloads_are_found_after_url_decoding():
    assert payload_kind("/search?q=%27%20OR%201%3D1--") == "sqli"
    assert payload_kind("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E") == "xss"
    assert payload_kind("/fetch?u=http%3A%2F%2F169.254.169.254%2F") == "ssrf"
    assert payload_kind("/rest/products/search?q=apple") is None


def test_rule_trigger_time_is_inside_the_attack():
    for h in run_rules(scenario_events(generate_scenario(7))):
        assert h.start <= h.trigger_at <= h.end


# ---------------------------------------------------------------- DEP-02

def test_feature_list_has_no_correlation_field():
    assert not FORBIDDEN_FEATURE_KEYS & set(FEATURES)


def test_correlation_fields_are_refused_by_feature_extraction():
    with pytest.raises(ValueError, match="DEP-02"):
        assert_no_correlation_fields({"event_id": "x", "exercise_run_id": "abc"})


def test_exercise_tag_cannot_change_any_feature_vector(events):
    """Same events with and without the API-02 tag -> identical features and scores."""
    tagged = [e.model_copy(update={"correlation": Correlation.from_raw("66f67171-8704-4437-9b92-de4f9b4715af", "exploit")})
              for e in events]
    untagged = [e.model_copy(update={"correlation": Correlation()}) for e in events]
    a = np.vstack([w.vector for w in build_windows(tagged)])
    b = np.vstack([w.vector for w in build_windows(untagged)])
    assert np.array_equal(a, b)


# ---------------------------------------------------------------- ML + XAI

def test_model_separates_attack_windows(model, scenario, events):
    from blue_team.detection.features import label_windows

    wins = build_windows(events)
    y = label_windows(wins, scenario.truth)
    proba = model.clf.predict_proba(np.vstack([w.vector for w in wins]))[:, 1]
    assert proba[y == 1].mean() > 0.6 > proba[y == 0].mean()


def test_shapley_values_add_up_to_the_score(model, events):
    w = max(build_windows(events), key=lambda w: w.vector.sum())
    exp = permutation_shap(model.clf, w.vector, model.background, n_perm=16, seed=3)
    assert exp.base_value + exp.values.sum() == pytest.approx(exp.prediction, abs=1e-9)
    top = exp.top(FEATURES, w.vector, k=3)
    assert len(top) <= 3 and all(t["feature"] in FEATURES for t in top)


def test_shapley_is_reproducible(model, events):
    w = build_windows(events)[5]
    a = permutation_shap(model.clf, w.vector, model.background, n_perm=8, seed=1).values
    b = permutation_shap(model.clf, w.vector, model.background, n_perm=8, seed=1).values
    assert np.array_equal(a, b)


def test_low_confidence_band_and_trusted_high_scores(model):
    class Fixed:
        def __init__(self, p):
            self.p = np.array(p)

        def predict_proba(self, X):
            return np.c_[1 - self.p, self.p]

    m = DetectorModel(Fixed([0.55, 0.95, 0.2]), model.novelty_model, model.novelty_cutoff, model.background)
    v = m.predict(np.zeros((3, len(FEATURES))))
    assert v[0].is_alert and v[0].low_confidence     # just over the threshold -> human review
    assert v[1].is_alert and not v[1].low_confidence
    assert not v[2].is_alert and not v[2].low_confidence


def test_training_needs_both_classes():
    with pytest.raises(ValueError):
        train(np.zeros((4, len(FEATURES))), np.zeros(4, dtype=int))


def test_model_file_round_trip(model, tmp_path):
    p = tmp_path / "m.joblib"
    model.save(p)
    assert DetectorModel.load(p).version == model.version


def test_every_alert_is_explained_and_attack_alerts_found(model, assets, scenario, events):
    alerts = DetectionEngine(model, assets).detect(events)
    assert alerts
    for a in alerts:
        assert a.xai["summary"] and a.evidence
        assert a.xai["rule_reasons"] or a.xai["top_features"]
    covered = {sc for a in alerts for sc in {scenario.truth.get(e.event_id) for e in a.evidence} if sc}
    assert {"A1", "A2", "A3", "A4", "A5", "A6"} <= covered
    spray = next(a for a in alerts if a.source == "R-AUTH-001")
    assert spray.asset_hostname == "dc01.corp.lab" and spray.asset_tier == 1 and spray.trigger_at <= spray.detected_at


def test_every_burst_is_evaluated_not_only_the_largest():
    """M06-01: a second attack from the same source an hour later is its own hit."""
    def request(clock, second):
        return lab_proxy.parse(json.dumps({"ts": f"2026-12-15T{clock}:{second:02d}Z", "src_ip": "10.10.0.66",
                                           "host": "juice-shop.lab", "method": "GET", "status": 200,
                                           "path": "/rest/products/search?q=' OR 1=1--"}))

    events = [request("10:00", s) for s in range(5)] + [request("11:00", s) for s in range(3)]
    hits = [h for h in run_rules(events) if h.rule_id == "R-WEB-004"]
    assert [len(h.evidence) for h in hits] == [5, 3]


def test_lateral_movement_is_detected_through_the_graph(model, assets):
    """M06-02: fan-out over account->host edges, on a seed never used in training."""
    sc = generate_scenario(4242, attacks=("A7",))
    alerts = DetectionEngine(model, assets).detect(
        scenario_events(sc))
    lateral = [a for a in alerts if a.mitre_ids == ["T1021"]]
    assert lateral and any(t["feature"].startswith("lateral_") for t in lateral[0].xai["top_features"])
