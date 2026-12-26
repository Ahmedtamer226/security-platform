"""Shared contract checks: Incident v1.0 schema <-> Pydantic model <-> fixtures."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

from blue_team.integration.incident import Incident

pytestmark = pytest.mark.contract
ROOT = Path(__file__).resolve().parents[3]


def test_schema_is_valid_draft_2020_12(schemas):
    jsonschema.Draft202012Validator.check_schema(schemas["incident"])
    jsonschema.Draft202012Validator.check_schema(schemas["event"])


def test_schema_and_model_have_the_same_fields(schemas):
    schema = schemas["incident"]
    assert set(schema["properties"]) == set(Incident.model_fields)
    assert set(schema["properties"]) - set(schema["required"]) == {"alert_explanations", "recommendation_reason"}


def test_fixtures_validate_against_schema_and_model(schemas):
    data = json.loads((ROOT / "shared" / "fixtures" / "blue" / "incidents_sample.json").read_text())
    assert data
    for inc in data:
        jsonschema.validate(inc, schemas["incident"])
        assert Incident.model_validate(inc).payload() == inc  # lossless round trip
    for ev in json.loads((ROOT / "shared" / "fixtures" / "blue" / "normalized_events_sample.json").read_text()):
        jsonschema.validate(ev, schemas["event"])


def test_schema_rejects_patched_without_control_check(schemas):
    inc = json.loads((ROOT / "shared" / "fixtures" / "blue" / "incidents_sample.json").read_text())[0]
    inc["poc_retests"][0]["control_check"] = "failed"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(inc, schemas["incident"])


def test_lab_proxy_sync_renders_and_reloads(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "lab" / "proxy"))
    sys.path.insert(0, str(ROOT / "blue" / "src" / "blue_team" / "soar"))
    import containment_sync

    calls = []
    monkeypatch.setattr(containment_sync, "DST", tmp_path / "containment.conf")
    monkeypatch.setattr(containment_sync.subprocess, "run",
                        lambda argv, check=False: calls.append(argv) or type("R", (), {"returncode": 0})())
    ok = containment_sync.apply({"revision": 2, "rules": [{"rule_id": "b", "action": "block_ip", "value": "172.20.0.10"}]})
    assert ok and "172.20.0.10 1;" in (tmp_path / "containment.conf").read_text()
    assert calls == [["nginx", "-t", "-q"], ["nginx", "-s", "reload"]]
