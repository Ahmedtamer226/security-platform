"""M01-05: incidents survive restarts, queued posts are resent, re-ingest does not duplicate."""

from __future__ import annotations

import json
import urllib.error
from datetime import timedelta

import pytest

from blue_team.config import load_settings
from blue_team.integration.grc_client import FixtureGrc, GrcError, HttpGrc
from blue_team.samples import generate_scenario, write_scenario
from blue_team.service import BlueService

from ..conftest import BLUE_ROOT


def _service(tmp_path, model, **kw):
    logs = tmp_path / "logs"
    if not logs.is_dir():
        write_scenario(generate_scenario(7), logs)
    settings = load_settings(env={"MODE": "standalone", "BLUE_STATE_DIR": str(tmp_path / "s"), "BLUE_LOG_DIR": str(logs)})
    return BlueService(settings, model, **kw)


def test_restart_keeps_incidents_and_pending_approvals(tmp_path, model):
    first = _service(tmp_path, model)
    first.process_directory()
    before = {i: r.to_json() for i, r in first.incidents.items()}
    second = _service(tmp_path, model)
    assert {i: r.to_json() for i, r in second.incidents.items()} == before
    pending = next(r for r in second.incidents.values() if r.status == "pending_approval")
    second.approve(pending.incident_id, "soc-analyst-01")
    assert _service(tmp_path, model).incidents[pending.incident_id].approved_by == "soc-analyst-01"


def test_reingest_after_restart_opens_nothing_new(tmp_path, model):
    first = _service(tmp_path, model)
    first.process_directory()
    ids = set(first.incidents)
    second = _service(tmp_path, model)
    second.process_directory()
    assert set(second.incidents) == ids


def test_an_attack_that_grows_extends_its_incident(tmp_path, model):
    svc = _service(tmp_path, model)
    svc.process_directory()
    rec = next(r for r in svc.incidents.values() if len(r.alerts) > 0 and r.intent)
    extra = rec.alerts[0].__class__(**{**rec.alerts[0].__dict__, "alert_id": "extra",
                                        "evidence": [rec.alerts[0].evidence[0].model_copy(update={"event_id": "new-event"})]})
    grown = rec.__class__(**{**rec.__dict__, "incident_id": "other", "alerts": [rec.alerts[0], extra]})
    revision = rec.revision
    assert svc._to_open(grown) == [] and rec.revision == revision + 1
    assert [a.alert_id for a in rec.alerts][-1] == "extra"


class _Flaky(FixtureGrc):
    down = True

    def active_exercise(self):
        if self.down:
            raise GrcError("down")
        return super().active_exercise()


def test_incidents_are_held_while_grc_is_unknown_and_sent_later(tmp_path, model):
    grc = _Flaky(BLUE_ROOT / "fixtures", tmp_path / "sent.jsonl", "66f67171-8704-4437-9b92-de4f9b4715af")
    svc = _service(tmp_path, model, grc=grc)
    svc.s.mode = "integrated"
    recs = svc.process_directory()
    assert recs and svc.incidents and not (tmp_path / "sent.jsonl").exists()
    grc.down = False
    svc.sync()
    sent = [json.loads(x) for x in (tmp_path / "sent.jsonl").read_text().splitlines()]
    assert {p["incident_id"] for p in sent} == {r.incident_id for r in svc.incidents.values() if r.asset_id}


def test_outbox_is_resent_once_with_the_highest_revision(tmp_path):
    posted, up = [], [False]

    def opener(req, timeout):
        if not up[0]:
            raise urllib.error.URLError("down")
        posted.append(json.loads(req.data))

        class R:
            status = 201

            def read(self):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        return R()

    now = [1000.0]
    grc = HttpGrc("http://grc", "t", tmp_path / "outbox.jsonl", opener=opener, sleep=lambda _s: None,
                  clock=lambda: now[0])
    for revision in (1, 2):
        assert grc.post_incident({"incident_id": "i", "revision": revision}).queued
    assert grc.flush_outbox() == 0  # still down: nothing lost
    up[0], now[0] = True, now[0] + 60
    assert grc.flush_outbox() == 1 and [p["revision"] for p in posted] == [2]
    assert grc.flush_outbox() == 0 and not (tmp_path / "outbox.jsonl").exists()


def _grown(rec, *alerts):
    """What a later detection pass reports for this incident's group."""
    return rec.__class__(**{**rec.__dict__, "incident_id": "grown", "alerts": list(alerts), "status": "not_required",
                            "resolved_at": None, "closed_through": None})


def _copy(alert, **changes):
    return alert.__class__(**{**alert.__dict__, **changes})


def test_a_closed_incident_never_swallows_new_activity(tmp_path, model):
    svc = _service(tmp_path, model)
    svc.process_directory()
    rec = next(r for r in svc.incidents.values() if r.status == "pending_approval")
    old = rec.alerts[0]
    svc.reject(rec.incident_id, "soc-analyst-01", "looked benign")
    revision, count = rec.revision, len(rec.alerts)
    assert svc._to_open(_grown(rec, old)) == []  # nothing new: stays quiet

    for later in (_copy(old, alert_id="3f0c0000-0000-4000-8000-000000000001",
                        evidence=[old.evidence[0].model_copy(update={"event_id": "new-event"})]),
                  _copy(old, last_seen=old.last_seen + timedelta(minutes=3))):
        group = [later] if later.alert_id == old.alert_id else [old, later]
        opened = svc._to_open(_grown(rec, *group))
        assert [a.alert_id for r in opened for a in r.alerts] == [later.alert_id]
        new = opened[0]
        assert new.incident_id not in svc.incidents and new.recurred_from == rec.incident_id
        svc._decide(new, [])
        assert new.status == "pending_approval" and not new.driver_results
    assert rec.revision == revision and len(rec.alerts) == count


def test_simulated_containment_cannot_be_resolved(tmp_path, model):
    svc = _service(tmp_path, model)
    svc.process_directory()
    rec = next(r for r in svc.incidents.values() if r.status == "pending_approval")
    rec.status = "simulated"
    with pytest.raises(ValueError, match="simulated"):
        svc.resolve(rec.incident_id, "soc-analyst-01")
    assert rec.resolved_at is None and not rec.closed


def test_a_burst_restarted_by_trimming_is_not_a_new_attack(tmp_path, model):
    svc = _service(tmp_path, model)
    svc.process_directory()
    rec = next(r for r in svc.incidents.values() if r.intent and len(r.alerts[0].evidence) > 1)
    old = rec.alerts[0]
    tail = _copy(old, alert_id="3f0c0000-0000-4000-8000-000000000002", evidence=old.evidence[1:])
    assert svc._to_open(_grown(rec, tail)) == []

class _Exercises(FixtureGrc):
    current: str | None = "11111111-1111-4111-8111-111111111111"

    def active_exercise(self):
        return self.current


def test_a_later_exercise_never_takes_over_a_delivered_incident(tmp_path, model):
    """GRC refuses a revision whose exercise changed, so an incident keeps its first one."""
    grc = _Exercises(BLUE_ROOT / "fixtures", tmp_path / "sent.jsonl", _Exercises.current)
    svc = _service(tmp_path, model, grc=grc)
    svc.s.mode = "integrated"
    svc.process_directory()
    first = grc.current
    rec = next(r for r in svc.incidents.values() if r.status == "pending_approval" and r.asset_id)
    grc.current = None  # the exercise ends, then the analyst decides
    svc.sync()
    svc.reject(rec.incident_id, "soc-analyst-01", "benign")
    grc.current = "22222222-2222-4222-8222-222222222222"
    svc.sync()
    sent = [json.loads(x) for x in (tmp_path / "sent.jsonl").read_text().splitlines()]
    mine = [p for p in sent if p["incident_id"] == rec.incident_id]
    assert len(mine) >= 2 and {p["exercise_run_id"] for p in mine} == {first}
