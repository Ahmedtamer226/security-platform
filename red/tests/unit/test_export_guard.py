"""Export guard (ADR-004: export guard, D6 zero score, D7 secret checks, Q3 size cap).

All values below are synthetic. The JWT-shaped strings are built in the test from
harmless JSON (``{"alg":"none"}``, ``{"sub":"1"}``) and carry no signature.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any

import pytest

from red_team.models import Finding
from red_team.reporting.export_guard import (
    MAX_FINDING_BYTES,
    ExportRejectedError,
    RejectCode,
    SecretStore,
    check_before_send,
    prepare_for_queue,
)

CAPTURED = "synthetic-session-value-0001"


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


FAKE_JWT = f"{_b64({'alg': 'none'})}.{_b64({'sub': '1'})}."
NOT_A_JWT_HEADER = f"{_b64({'typ': 'JWT'})}.{_b64({'sub': '1'})}.x"


def _doc(fixture_doc) -> dict[str, Any]:
    return fixture_doc("findings_sample")


def _bytes(doc: dict) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode()


def _reject(
    fn: Callable[[], Any], code: RejectCode, path: str | None = None
) -> ExportRejectedError:
    with pytest.raises(ExportRejectedError) as info:
        fn()
    assert info.value.code is code
    if path is not None:
        assert info.value.path == path
    return info.value


def _guard_both(doc: dict, code: RejectCode, path: str | None = None) -> None:
    """A rule outside check 1 must fail in both entry points."""
    _reject(lambda: prepare_for_queue(Finding.model_validate(doc), SecretStore()), code, path)
    _reject(lambda: check_before_send(_bytes(doc)), code, path)


#: The PoC step body is an open object (PoC v1.0), so arbitrary strings, keys
#: included, can legally appear there; the closed ``sarif`` log cannot hold them.
NOTE_PATH = "$.poc.steps[0].body.note"
KEY_PATH = "$.poc.steps[0].body[<key>]"


def _set_property(doc: dict, key: str, value: Any) -> None:
    doc["poc"]["steps"][0]["body"][key] = value


# ---- happy path and byte stability ---------------------------------------------------


def test_sample_passes_and_bytes_are_the_single_dump(fixture_doc) -> None:
    f = Finding.model_validate(_doc(fixture_doc))
    data = prepare_for_queue(f, SecretStore([CAPTURED]))
    assert data == f.model_dump_json().encode("utf-8")
    assert check_before_send(data) == f


def test_lab_credentials_in_poc_body_are_not_flagged(fixture_doc) -> None:
    """SRS A-01 synthetic lab password in the PoC login body passes checks 3-5."""
    doc = _doc(fixture_doc)
    assert "lab-only-pass-1" in json.dumps(doc)
    check_before_send(_bytes(doc))


#: Synthetic response-derived values of the kind the store is meant to hold (D7).
RESPONSE_DERIVED = ["synthetic-session-token-0002", "csrf-synthetic-0003", "sid=synthetic0004"]


def test_full_guard_passes_chained_poc_with_response_derived_store(fixture_doc) -> None:
    """D7 secret store contents: response-derived values only, so the login step passes."""
    f = Finding.model_validate(_doc(fixture_doc))
    data = prepare_for_queue(f, SecretStore(RESPONSE_DERIVED))
    assert b"lab-only-pass-1" in data


def test_lab_credentials_must_not_be_in_the_store(fixture_doc) -> None:
    """Why D7 excludes Red's own lab credentials: check 1 would block the chained PoC."""
    f = Finding.model_validate(_doc(fixture_doc))
    exc = _reject(
        lambda: prepare_for_queue(f, SecretStore([*RESPONSE_DERIVED, "lab-only-pass-1"])),
        RejectCode.CAPTURED_VALUE,
        "$.poc.steps[0].body.password",
    )
    assert "lab-only-pass-1" not in str(exc)


# ---- Q3 size cap ---------------------------------------------------------------------


def _padded(fixture_doc, size: int) -> dict:
    doc = _doc(fixture_doc)
    _set_property(doc, "pad", "")
    base = len(Finding.model_validate(doc).model_dump_json().encode())
    _set_property(doc, "pad", "x" * (size - base))
    return doc


def test_exactly_one_mib_is_accepted(fixture_doc) -> None:
    doc = _padded(fixture_doc, MAX_FINDING_BYTES)
    data = prepare_for_queue(Finding.model_validate(doc), SecretStore())
    assert len(data) == MAX_FINDING_BYTES


def test_one_byte_over_is_rejected(fixture_doc) -> None:
    doc = _padded(fixture_doc, MAX_FINDING_BYTES + 1)
    _guard_both(doc, RejectCode.PAYLOAD_TOO_LARGE)


# ---- runtime re-validation -----------------------------------------------------------


def test_tampered_bytes_are_rejected_with_path_only(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    doc["verified"] = False
    exc = _reject(lambda: check_before_send(_bytes(doc)), RejectCode.INVALID_FINDING, "$.verified")
    assert exc.__cause__ is None and exc.__suppress_context__


def test_malformed_json_is_rejected() -> None:
    _reject(lambda: check_before_send(b'{"schema_version":'), RejectCode.INVALID_FINDING)


def test_nested_mutation_after_construction_is_caught(fixture_doc) -> None:
    """validate_assignment does not see a change to a nested object; re-validation does."""
    f = Finding.model_validate(_doc(fixture_doc))
    f.evidence.detail = "changed after construction"
    _reject(lambda: prepare_for_queue(f, SecretStore()), RejectCode.INVALID_FINDING)


def test_sarif_mutation_after_construction_is_caught(fixture_doc) -> None:
    f = Finding.model_validate(_doc(fixture_doc))
    f.sarif.result.rule_id = "CWE-79"
    _reject(lambda: prepare_for_queue(f, SecretStore()), RejectCode.INVALID_FINDING, "$")


def test_check_2_raw_sensitive_header_is_rejected(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    doc["poc"]["steps"][1]["headers"]["Authorization"] = "Bearer synthetic0raw0value0123"
    exc = _reject(lambda: check_before_send(_bytes(doc)), RejectCode.INVALID_FINDING)
    assert exc.path.startswith("$.poc.steps[1]")
    assert "synthetic0raw0value0123" not in str(exc)


# ---- D6 / Q8 zero score --------------------------------------------------------------


def test_zero_score_finding_is_not_exported(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N"
    for target in (doc, doc["poc"]["vulnerability"]):
        target["cvss_vector"], target["cvss_score"] = vector, 0.0
    doc["sarif"]["runs"][0]["results"][0]["level"] = "none"  # D6 band of 0.0
    Finding.model_validate(doc)  # the contract allows 0.0 (STD 6.1)
    _guard_both(doc, RejectCode.ZERO_SCORE, "$.cvss_score")


# ---- D7 check 1: run secret store ----------------------------------------------------


def test_check_1_finds_run_secret_anywhere(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", f"value was {CAPTURED} here")
    f = Finding.model_validate(doc)
    exc = _reject(
        lambda: prepare_for_queue(f, SecretStore([CAPTURED])),
        RejectCode.CAPTURED_VALUE,
        NOTE_PATH,
    )
    assert CAPTURED not in str(exc)
    assert CAPTURED not in repr(exc)


def test_check_1_covers_object_keys(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, CAPTURED, 1)
    exc = _reject(
        lambda: prepare_for_queue(Finding.model_validate(doc), SecretStore([CAPTURED])),
        RejectCode.CAPTURED_VALUE,
        KEY_PATH,
    )
    assert CAPTURED not in str(exc)


def test_jwt_as_object_key_is_reported_without_the_key(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, FAKE_JWT, 1)
    _guard_both(doc, RejectCode.JWT, KEY_PATH)


def test_check_1_is_not_part_of_check_before_send(fixture_doc) -> None:
    """After a restart the store is gone (PLAN p.15); queued bytes passed check 1 earlier."""
    doc = _doc(fixture_doc)
    _set_property(doc, "note", CAPTURED)
    check_before_send(_bytes(doc))


def test_short_secrets_are_skipped() -> None:
    store = SecretStore(["1234567", "12345678"])
    assert len(store) == 1
    assert not store.found_in("value 1234567 here")
    assert store.found_in("value 12345678 here")


def test_secret_store_never_shows_values() -> None:
    store = SecretStore([CAPTURED])
    assert CAPTURED not in repr(store)
    with pytest.raises(TypeError):
        store.add(12345678)  # type: ignore[arg-type]


# ---- D7 check 3: JWT -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [FAKE_JWT, f"token={FAKE_JWT}sig", f"prefix.{FAKE_JWT}", f"Bearer {FAKE_JWT}x"],
)
def test_check_3_jwt_anywhere(fixture_doc, text: str) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", text)
    _guard_both(doc, RejectCode.JWT, NOTE_PATH)


@pytest.mark.parametrize(
    "text",
    ["juice-shop.lab.local", "version 1.2.3", "a.b.c", "a..b.c", NOT_A_JWT_HEADER, "eyJ.eyJ.eyJ"],
)
def test_check_3_look_alikes_pass(fixture_doc, text: str) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", text)
    check_before_send(_bytes(doc))


# ---- D7 check 4: credential-bearing free text ----------------------------------------


def _put_free_text(doc: dict, where: str, text: str) -> str:
    if where == "title":
        doc["title"] = doc["sarif"]["runs"][0]["results"][0]["message"]["text"] = text
        return "$.title"
    if where == "evidence":
        doc["evidence"]["detail"] = doc["poc"]["evidence"]["detail"] = text
        return "$.evidence.detail"
    if where == "chain":
        doc["chain_steps"][0]["description"] = text
        return "$.chain_steps[0].description"
    # SARIF message text must equal the title, so both change and $.title is reported.
    doc["title"] = doc["sarif"]["runs"][0]["results"][0]["message"]["text"] = text
    return "$.title"


FLAGGED = [
    "Reused Bearer abcdef0123456789xyz",
    "Bearer abcdefghijk-1234",  # 16 characters: the minimum
    "Header Basic dXNlcjpzeW50aGV0aWMxMjM=",
    "sent Authorization: abcdefghij0123456789",
    "sent Cookie: session=abc",
    "got Set-Cookie: sid=1; Path=/",
    "lower-case bearer abcdef0123456789xyz",
    "Basic access-control-bypass",  # accepted false positive (ADR-004 D7)
]
NOT_FLAGGED = [
    "Basic authentication accepted",
    "Bearer token reused across accounts",
    "Bearer abcdefghijklmnopqrstu.",
    "Bearer abc-123",
    "Bearer abcdefghij-1234",  # 15 characters: one short
    "Ends with Bearer abcdefghij-1234.",  # 15 + sentence period: still short
    "Cookie: flags were missing",
    "The session cookie lacked HttpOnly",
]


@pytest.mark.parametrize("where", ["title", "evidence", "chain", "sarif"])
@pytest.mark.parametrize("text", FLAGGED)
def test_check_4_flags_credential_text(fixture_doc, where: str, text: str) -> None:
    doc = _doc(fixture_doc)
    path = _put_free_text(doc, where, text)
    _guard_both(doc, RejectCode.CREDENTIAL_TEXT, path)


@pytest.mark.parametrize("text", NOT_FLAGGED)
def test_check_4_passes_ordinary_phrases(fixture_doc, text: str) -> None:
    doc = _doc(fixture_doc)
    for where in ("title", "chain", "sarif"):
        _put_free_text(doc, where, text)
    check_before_send(_bytes(doc))


def test_check_4_only_covers_free_text_fields(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", FLAGGED[0])
    check_before_send(_bytes(doc))


# ---- D7 check 5: private key blocks --------------------------------------------------


@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])
def test_check_5_private_key_marker(fixture_doc, kind: str) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", f"-----BEGIN {kind}PRIVATE KEY-----\nMII...")
    _guard_both(doc, RejectCode.PRIVATE_KEY)


def test_check_5_public_key_passes(fixture_doc) -> None:
    doc = _doc(fixture_doc)
    _set_property(doc, "note", "-----BEGIN PUBLIC KEY-----")
    check_before_send(_bytes(doc))


# ---- API misuse ----------------------------------------------------------------------


def test_entry_points_check_their_arguments(fixture_doc) -> None:
    f = Finding.model_validate(_doc(fixture_doc))
    with pytest.raises(TypeError):
        prepare_for_queue(_doc(fixture_doc), SecretStore())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        prepare_for_queue(f, None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        check_before_send(f.model_dump_json())  # type: ignore[arg-type]
