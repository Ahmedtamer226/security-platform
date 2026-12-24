"""Cross-team contract checks with Red (API-03, Finding v1.0).

Both directions, using the files Red owns in /shared:
1. every finding fixture Red publishes in shared/fixtures/red must pass GRC's validation;
2. the findings GRC's own tests send must pass Red's JSON Schema
   (shared/contracts/schemas/finding.schema.json).
Skips when the shared files are not in this checkout (e.g. GRC-only copy).
"""

from __future__ import annotations

import copy
import json

import pytest

from app.core.exceptions import APIError
from app.modules.gateway.validation import validate_finding
from app.schemas.finding import FindingIn
from tests import factories
from tests.conftest import REPO_ROOT

RED_FIXTURES = REPO_ROOT / "shared" / "fixtures" / "red"
SCHEMAS = REPO_ROOT / "shared" / "contracts" / "schemas"


def _red_findings() -> list:
    if not RED_FIXTURES.is_dir():
        return []
    found = []
    for path in sorted(RED_FIXTURES.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "poc" in data and "sarif" in data:
            found.append(pytest.param(data, id=path.name))
    return found


@pytest.mark.skipif(not RED_FIXTURES.is_dir(), reason="Red's shared fixtures not present")
@pytest.mark.parametrize("finding", _red_findings())
def test_grc_accepts_red_fixture_findings(finding: dict) -> None:
    validate_finding(FindingIn.model_validate_json(json.dumps(finding)))


def _validator():
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    if not (SCHEMAS / "finding.schema.json").exists():
        pytest.skip("Red's shared schema not present")
    registry = referencing.Registry()
    for path in SCHEMAS.glob("*.schema.json"):
        schema = json.loads(path.read_text(encoding="utf-8"))
        resource = referencing.Resource.from_contents(schema)
        registry = registry.with_resource(path.name, resource)
        if "$id" in schema:
            registry = registry.with_resource(schema["$id"], resource)
    finding_schema = json.loads((SCHEMAS / "finding.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(finding_schema, registry=registry)


def test_grc_test_findings_match_red_schema() -> None:
    validator = _validator()
    errors = [
        f"{'/'.join(map(str, e.path))}: {e.message}"
        for e in validator.iter_errors(factories.finding())
    ]
    assert errors == []


def test_null_chain_mitre_id_is_accepted() -> None:
    finding = factories.finding()
    finding["chain_steps"][0]["mitre_attack_id"] = None  # ADR-004: present, null when empty
    validate_finding(FindingIn.model_validate_json(json.dumps(finding)))


@pytest.mark.parametrize(
    "change, pointer",
    [
        (lambda f: f.update(detected_at="2026-12-14T09:00:00Z"), "/detected_at"),
        (
            lambda f: (
                f["chain_steps"].reverse()
                or [s.update(order=i + 1) for i, s in enumerate(f["chain_steps"])]
            ),
            "/chain_steps/1/poc_step_id",
        ),
        (lambda f: f["chain_steps"][1].update(poc_step_id="s1"), "/chain_steps/1/poc_step_id"),
    ],
    ids=["detected-before-poc", "chain-out-of-order", "chain-repeats-step"],
)
def test_contract_cross_field_rules(change, pointer: str) -> None:
    finding = copy.deepcopy(factories.finding())
    change(finding)
    with pytest.raises(APIError) as excinfo:
        validate_finding(FindingIn.model_validate_json(json.dumps(finding)))
    assert excinfo.value.field == pointer
