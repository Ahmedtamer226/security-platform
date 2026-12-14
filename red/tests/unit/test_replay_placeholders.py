"""R1 placeholders: extraction rules, secret store, rendering, and the probe default."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from red_team.models.poc import EvidenceType, PocStep
from red_team.reporting.export_guard import SecretStore
from red_team.verification.placeholders import (
    MAX_VALUE_LENGTH,
    PlaceholderError,
    extract_values,
    render_body,
    render_headers,
    render_url,
)
from red_team.verification.probes import EvidenceProbe, NoEvidenceProbe, Observation, ResponseView

TOKEN = "c3ludGhldGljLXRva2VuLXZhbHVl" * 2


def step(extract: dict[str, str]) -> PocStep:
    return PocStep.model_validate(
        {
            "step_id": "s1",
            "depends_on": [],
            "method": "POST",
            "url": "http://juice-shop.lab:3000/rest/user/login",
            "headers": {},
            "body": None,
            "timeout_ms": 5000,
            "expected": {"status": 200, "json_path": None, "body_contains": None},
            "extract": extract,
        }
    )


def test_scalars_are_extracted_as_text_and_secrets_are_kept() -> None:
    secrets = SecretStore()
    found = extract_values(
        step({"token": "$.t", "id": "$.n", "ratio": "$.f"}),
        {"t": TOKEN, "n": 12345678, "f": 0.5},
        secrets,
    )
    assert found == {"token": TOKEN, "id": "12345678", "ratio": "0.5"}
    assert secrets.found_in(TOKEN) and secrets.found_in("12345678")
    assert "0.5" not in repr(secrets)


@pytest.mark.parametrize(
    "value",
    [True, None, {"a": 1}, [1], "", "a\nb", "a\x00b", "x" * (MAX_VALUE_LENGTH + 1)],
)
def test_unusable_values_are_refused(value: Any) -> None:
    with pytest.raises(PlaceholderError) as err:
        extract_values(step({"v": "$.v"}), {"v": value}, SecretStore())
    assert err.value.code == "extraction_failed" and str(err.value) == "extraction_failed"


@pytest.mark.parametrize("document", [{"other": 1}, ["v"], "text"])
def test_absent_values_are_refused(document: Any) -> None:
    with pytest.raises(PlaceholderError, match="extraction_failed"):
        extract_values(step({"v": "$.v"}), document, SecretStore())


VALUES = {("s1", "token"): TOKEN, ("s1", "id"): "1/../admin?x=1#y"}


def test_url_values_are_percent_encoded() -> None:
    url = render_url("http://juice-shop.lab:3000/rest/basket/{{s1.id}}?t={{s1.token}}", VALUES)
    assert url == f"http://juice-shop.lab:3000/rest/basket/1%2F..%2Fadmin%3Fx%3D1%23y?t={TOKEN}"


def test_headers_and_bodies_are_rendered_without_mutating_the_original() -> None:
    headers = {"Authorization": "Bearer {{s1.token}}", "Accept": "application/json"}
    assert render_headers(headers, VALUES) == {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/json",
    }
    body = {"{{s1.token}}": ["{{s1.token}}", 3, {"n": "{{s1.id}}"}], "flag": True, "none": None}
    original = copy.deepcopy(body)
    assert render_body(body, VALUES) == {
        "{{s1.token}}": [TOKEN, 3, {"n": "1/../admin?x=1#y"}],  # keys are never rendered
        "flag": True,
        "none": None,
    }
    assert body == original
    assert render_body("a={{s1.token}}", VALUES) == f"a={TOKEN}"
    assert render_body(None, VALUES) is None


@pytest.mark.parametrize("render", [render_url, render_body])
def test_a_missing_value_is_an_error_with_a_code(render) -> None:
    with pytest.raises(PlaceholderError) as err:
        render("http://juice-shop.lab:3000/{{s2.token}}", VALUES)
    assert err.value.code == "placeholder_missing"


def test_the_default_probe_never_claims_proof() -> None:
    probe = NoEvidenceProbe()
    view = ResponseView("s1", "GET", "http://juice-shop.lab:3000/x", 200, b"secret-body", 3.0)
    assert isinstance(probe, EvidenceProbe) and probe.verifier is None
    assert probe.observe(EvidenceType.DOM_EXECUTION, view) is Observation.UNAVAILABLE
    assert "secret-body" not in repr(view)


@pytest.mark.parametrize("value", ["tł" + TOKEN, "café", "a\x7fb", "a\tb", " x"])
def test_header_values_must_be_printable_ascii(value: str) -> None:
    with pytest.raises(PlaceholderError) as err:
        render_headers({"Authorization": "Bearer {{s1.v}}"}, {("s1", "v"): value})
    assert err.value.code == "unsafe_header_value"
    for text in (str(err.value), repr(err.value), repr(err.value.args)):
        assert value not in text and TOKEN not in text
    assert err.value.__cause__ is None and err.value.__context__ is None


def test_the_same_value_is_fine_in_a_body_and_percent_encoded_in_a_url() -> None:
    values = {("s1", "v"): "korb-ü"}
    assert render_body({"b": "{{s1.v}}"}, values) == {"b": "korb-ü"}
    assert render_url("http://juice-shop.lab:3000/x/{{s1.v}}", values).endswith("/x/korb-%C3%BC")


def test_only_substituted_header_values_are_checked() -> None:
    # static PoC text is the PoC author's; the engine backstop handles what httpx refuses
    assert render_headers({"X-Note": "café"}, {}) == {"X-Note": "café"}


@pytest.mark.parametrize("value", [TOKEN + "\n", TOKEN + "x" * MAX_VALUE_LENGTH, {"t": TOKEN}])
def test_extraction_errors_never_carry_the_value(value: Any) -> None:
    with pytest.raises(PlaceholderError) as err:
        extract_values(step({"v": "$.v"}), {"v": value}, SecretStore())
    assert repr(err.value) == "PlaceholderError('extraction_failed')"
    assert err.value.__context__ is None
