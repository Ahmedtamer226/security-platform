"""M03-01 memory store and the shared canonical fingerprint. Synthetic data, no network."""

from __future__ import annotations

import ast
import copy
import json
import logging
import pickle
from pathlib import Path
from typing import Any

import pytest

import red_team.orchestrator as orchestrator_pkg
from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.common import HttpMethod
from red_team.models.poc import PocReplay
from red_team.orchestrator.fingerprint import (
    FingerprintError,
    canonical_json,
    canonical_sha256,
    payload_fingerprint,
)
from red_team.orchestrator.memory import (
    Attempt,
    AttemptOutcome,
    MemoryStore,
    MemoryStoreError,
    SecretKind,
    SecretRef,
)
from red_team.reporting.secrets import SecretStore
from red_team.verification import poc_digest
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json

OTHER_RUN = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"
HOST = "juice-shop.lab:3000"
# synthetic session material, never real
JWT = "eyJhbGciOiJub25lIn0." + "eyJzdWIiOiJzeW50aGV0aWMtYWxpY2UifQ" + ".c3luLXNpZw"
COOKIE = "c2Vzc2lvbi1jb29raWUtc3ludGhldGlj"
CSRF = "Y3NyZi10b2tlbi1zeW50aGV0aWMtMDE"
SECRETS = (JWT, COOKIE, CSRF)


def asm(**changes: Any) -> AttackSurfaceMap:
    data = load_json(FIXTURE_DIR / "asm_sample.json")
    data.update(changes)
    return AttackSurfaceMap.model_validate(data)


@pytest.fixture
def secrets() -> SecretStore:
    return SecretStore()


@pytest.fixture
def memory(secrets: SecretStore) -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    store.add_surface(asm())
    return store


def filled(memory: MemoryStore) -> MemoryStore:
    memory.put_secret(SecretKind.JWT, HOST, "Authorization", JWT)
    memory.put_secret(SecretKind.COOKIE, HOST, "token", COOKIE)
    memory.put_secret(SecretKind.CSRF, HOST, "X-CSRF-Token", CSRF)
    search = memory.endpoint("ep-002")
    memory.record_attempt(search, {"q": "probe-1"}, technique="xss.reflected", outcome="failed")
    memory.record_attempt(search, {"q": "probe-2"}, technique="xss.reflected", outcome="candidate")
    return memory


# ---- construction -------------------------------------------------------------------------


@pytest.mark.parametrize("run_id", ["not-a-uuid", "66F67171-8704-4437-9B92-DE4F9B4715AF", 7, None])
def test_the_run_id_must_be_a_canonical_uuid4(secrets, run_id) -> None:
    with pytest.raises(MemoryStoreError, match="invalid_exercise_run_id"):
        MemoryStore(run_id, secrets)


def test_the_runs_secret_store_is_required() -> None:
    with pytest.raises(TypeError, match="SecretStore"):
        MemoryStore(FIXTURE_EXERCISE_RUN_ID, set())  # type: ignore[arg-type]


# ---- session secrets ----------------------------------------------------------------------


def test_every_secret_is_registered_in_the_runs_secret_store(memory, secrets) -> None:
    filled(memory)
    for value in SECRETS:
        assert secrets.found_in(f"export text with {value} inside")
    assert len(secrets) == 3


def test_secrets_are_filed_per_kind_host_and_name(memory) -> None:
    filled(memory)
    assert memory.get_secret(SecretKind.JWT, HOST, "Authorization") == JWT
    assert memory.get_secret("cookie", "JUICE-SHOP.lab:3000", "token") == COOKIE  # host case
    assert memory.get_secret(SecretKind.CSRF, HOST, "X-CSRF-Token") == CSRF
    assert memory.get_secret(SecretKind.COOKIE, "flask-lab.lab:5000", "token") is None
    assert memory.get_secret(SecretKind.JWT, HOST, "token") is None
    assert memory.cookies_for(HOST) == {"token": COOKIE}
    assert memory.cookies_for("flask-lab.lab:5000") == {}


def test_a_refreshed_secret_replaces_the_old_one_but_both_stay_blocked(memory, secrets) -> None:
    memory.put_secret(SecretKind.COOKIE, HOST, "token", COOKIE)
    newer = COOKIE[::-1]
    ref = memory.put_secret(SecretKind.COOKIE, HOST, "token", newer)
    assert ref == SecretRef(SecretKind.COOKIE, HOST, "token")
    assert memory.get_secret(SecretKind.COOKIE, HOST, "token") == newer
    assert secrets.found_in(COOKIE) and secrets.found_in(newer)


def test_refs_and_discard_never_expose_values(memory, secrets) -> None:
    filled(memory)
    memory.put_secret(SecretKind.COOKIE, "flask-lab.lab:5000", "session", COOKIE + "x")
    refs = memory.secret_refs(HOST)
    assert {r.kind for r in refs} == set(SecretKind) and all(r.host == HOST for r in refs)
    assert len(memory.secret_refs()) == 4
    assert all(value not in repr(memory.secret_refs()) for value in SECRETS)
    assert memory.discard_secrets(HOST) == 3
    assert memory.secret_refs() == (SecretRef(SecretKind.COOKIE, "flask-lab.lab:5000", "session"),)
    assert memory.get_secret(SecretKind.JWT, HOST, "Authorization") is None
    assert secrets.found_in(JWT)  # still refused at export after the session ends


@pytest.mark.parametrize(
    ("kind", "name", "value", "code"),
    [
        (SecretKind.COOKIE, "token", "", "invalid_secret_value"),
        (SecretKind.COOKIE, "token", "two words", "invalid_secret_value"),
        (SecretKind.COOKIE, "token", "line\r\nX-Evil: 1", "invalid_secret_value"),
        (SecretKind.COOKIE, "token", "café-" + COOKIE, "invalid_secret_value"),
        (SecretKind.COOKIE, "token", "x" * 8193, "invalid_secret_value"),
        (SecretKind.COOKIE, "token", b"bytes-value", "invalid_secret_value"),
        (SecretKind.JWT, "Authorization", COOKIE, "invalid_secret_value"),  # not JWT-shaped
        (SecretKind.COOKIE, "", COOKIE, "invalid_secret_name"),
        (SecretKind.COOKIE, "bad name", COOKIE, "invalid_secret_name"),
        (SecretKind.COOKIE, "a;b", COOKIE, "invalid_secret_name"),
        (SecretKind.COOKIE, None, COOKIE, "invalid_secret_name"),
    ],
)
def test_unusable_secrets_are_refused_without_echoing_them(
    memory, secrets, kind, name, value, code
) -> None:
    with pytest.raises(MemoryStoreError) as err:
        memory.put_secret(kind, HOST, name, value)
    assert err.value.code == code
    assert repr(err.value) == f"MemoryStoreError('{code}')"
    assert err.value.__context__ is None
    assert len(secrets) == 0 and memory.secret_refs() == ()


@pytest.mark.parametrize(
    "host",
    ["", "http://juice-shop.lab", "juice-shop.lab/path", "bad host", "a" * 300, None, "-x.lab"],
)
def test_hosts_are_plain_host_names(memory, host) -> None:
    with pytest.raises(MemoryStoreError, match="invalid_host"):
        memory.put_secret(SecretKind.COOKIE, host, "token", COOKIE)


def test_an_unknown_secret_kind_is_refused(memory) -> None:
    with pytest.raises(ValueError, match="api_key"):
        memory.put_secret("api_key", HOST, "token", COOKIE)


def test_the_store_itself_never_shows_or_serializes_secrets(memory) -> None:
    filled(memory)
    text = repr(memory) + str(memory)
    assert all(value not in text for value in SECRETS)
    assert "secrets=3" in text and "attempts=2" in text
    for leak in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="never copied or serialized"):
            leak(memory)


def test_no_logger_sees_a_secret(memory, caplog) -> None:
    for name in (None, "red_team", "httpx"):
        caplog.set_level(logging.DEBUG, logger=name)
    filled(memory)
    memory.cookies_for(HOST)
    memory.discard_secrets(HOST)
    for bad in ("two words", "line\nX"):
        with pytest.raises(MemoryStoreError):
            memory.put_secret(SecretKind.COOKIE, HOST, "token", bad)
    text = "\n".join(logging.Formatter("%(name)s %(message)s").format(r) for r in caplog.records)
    assert all(value not in text for value in SECRETS)


# ---- discovered endpoints -----------------------------------------------------------------


def test_a_recon_map_of_this_run_is_merged(secrets) -> None:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    assert store.add_surface(asm()) == 5
    assert store.add_surface(asm()) == 0  # same endpoints again: nothing new
    assert [e.id for e in store.endpoints()] == ["ep-001", "ep-002", "ep-003", "ep-004", "ep-005"]
    login = store.endpoint("ep-001")
    assert login.method is HttpMethod.POST and login.url.endswith("/rest/user/login")
    assert store.endpoint("ep-999") is None


def test_a_map_from_another_run_is_refused(secrets) -> None:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    with pytest.raises(MemoryStoreError, match="exercise_run_mismatch"):
        store.add_surface(asm(exercise_run_id=OTHER_RUN))
    assert store.endpoints() == ()


def test_a_newer_map_refines_an_endpoint_and_may_renumber_it(memory) -> None:
    data = load_json(FIXTURE_DIR / "asm_sample.json")
    search = next(e for e in data["endpoints"] if e["id"] == "ep-002")
    search["id"] = "ep-010"
    search["auth_required"] = True
    data["endpoints"] = [search]
    data["session"] = None  # its login endpoint is not in this partial map
    assert memory.add_surface(AttackSurfaceMap.model_validate(data)) == 0  # same method+URL
    assert memory.endpoint("ep-010").auth_required is True
    assert len(memory.endpoints()) == 5


def test_returned_endpoints_are_copies(memory) -> None:
    memory.endpoint("ep-002").params.clear()
    memory.endpoints()[1].params.clear()
    assert memory.endpoint("ep-002").params != []


def test_type_checks(memory) -> None:
    with pytest.raises(TypeError, match="AttackSurfaceMap"):
        memory.add_surface({"endpoints": []})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Endpoint"):
        memory.add_endpoint({"id": "ep-001"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Endpoint"):
        memory.has_tried("ep-001", "x")  # type: ignore[arg-type]


def test_the_endpoint_cap_holds(secrets) -> None:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets, max_endpoints=2)
    with pytest.raises(MemoryStoreError, match="memory_full"):
        store.add_surface(asm())
    assert len(store.endpoints()) == 2


# ---- past attempts ------------------------------------------------------------------------


def test_tried_payloads_are_recognised_whatever_their_key_order(memory) -> None:
    basket = memory.endpoint("ep-004")
    attempt = memory.record_attempt(
        basket,
        {"ProductId": 1, "BasketId": "2", "quantity": 1},
        technique="idor.basket",
        outcome=AttemptOutcome.FAILED,
    )
    assert attempt == Attempt(
        1, attempt.fingerprint, HttpMethod.POST, basket.url, "idor.basket", AttemptOutcome.FAILED
    )
    assert memory.has_tried(basket, {"quantity": 1, "BasketId": "2", "ProductId": 1})
    assert not memory.has_tried(basket, {"quantity": 2, "BasketId": "2", "ProductId": 1})
    assert not memory.has_tried(basket, {"ProductId": 1, "BasketId": 2, "quantity": 1})  # 2 != "2"
    assert not memory.has_tried(
        memory.endpoint("ep-002"), {"ProductId": 1, "BasketId": "2", "quantity": 1}
    )


def test_the_ledger_keeps_hashes_and_labels_never_payloads(memory) -> None:
    filled(memory)
    payload = "<marker-payload-text-never-stored>"
    memory.record_attempt(
        memory.endpoint("ep-002"), {"q": payload}, technique="xss.reflected", outcome="blocked"
    )
    text = repr(memory.attempts()) + json.dumps(memory.snapshot())
    assert payload not in text and "marker-payload" not in text


def test_attempts_can_be_filtered_by_endpoint_and_outcome(memory) -> None:
    filled(memory)
    login = memory.endpoint("ep-001")
    memory.record_attempt(login, {"email": "x"}, technique="sqli.login", outcome="error")
    assert [a.seq for a in memory.attempts()] == [1, 2, 3]
    assert [a.seq for a in memory.attempts(login)] == [3]
    assert [a.seq for a in memory.failed_attempts()] == [1]
    assert memory.failed_attempts(login) == ()
    assert [a.outcome for a in memory.attempts(outcome=AttemptOutcome.CANDIDATE)] == ["candidate"]


@pytest.mark.parametrize(
    ("payload", "technique", "outcome", "code"),
    [
        ({1, 2}, "xss.reflected", "failed", "invalid_payload"),
        ({"q": float("nan")}, "xss.reflected", "failed", "invalid_payload"),
        ({"q": "x"}, "", "failed", "invalid_technique"),
        ({"q": "x"}, "Free text with spaces", "failed", "invalid_technique"),
        ({"q": "x"}, "x" * 65, "failed", "invalid_technique"),
        ({"q": "x"}, None, "failed", "invalid_technique"),
    ],
)
def test_bad_attempt_records_are_refused(memory, payload, technique, outcome, code) -> None:
    with pytest.raises(MemoryStoreError, match=code):
        memory.record_attempt(
            memory.endpoint("ep-002"), payload, technique=technique, outcome=outcome
        )
    assert memory.attempts() == ()


def test_an_unknown_outcome_is_refused(memory) -> None:
    with pytest.raises(ValueError, match="succeeded"):
        memory.record_attempt(memory.endpoint("ep-002"), "x", technique="t", outcome="succeeded")


def test_attempts_need_an_endpoint_this_run_discovered(memory) -> None:
    stranger = memory.endpoint("ep-002").model_copy(update={"url": "http://juice-shop.lab:3000/x"})
    with pytest.raises(MemoryStoreError, match="unknown_endpoint"):
        memory.record_attempt(stranger, "x", technique="t", outcome="failed")
    with pytest.raises(MemoryStoreError, match="unknown_endpoint"):
        memory.has_tried(stranger, "x")


def test_the_attempt_cap_holds(secrets) -> None:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets, max_attempts=1)
    store.add_surface(asm())
    store.record_attempt(store.endpoint("ep-002"), "a", technique="t", outcome="failed")
    with pytest.raises(MemoryStoreError, match="memory_full"):
        store.record_attempt(store.endpoint("ep-002"), "b", technique="t", outcome="failed")


# ---- persistence --------------------------------------------------------------------------


def test_a_snapshot_round_trips_without_any_secret(memory, secrets) -> None:
    filled(memory)
    data = json.loads(json.dumps(memory.snapshot()))  # plain JSON data
    assert all(value not in json.dumps(data) for value in SECRETS)
    restored = MemoryStore.from_snapshot(data, SecretStore())
    assert restored.exercise_run_id == FIXTURE_EXERCISE_RUN_ID
    assert restored.attempts() == memory.attempts()
    assert restored.endpoints() == memory.endpoints()
    assert restored.has_tried(restored.endpoint("ep-002"), {"q": "probe-1"})
    assert restored.secret_refs() == ()  # a restarted run logs in again
    assert restored.snapshot() == data


def _tampered(memory: MemoryStore, change) -> dict[str, Any]:
    data = filled(memory).snapshot()
    change(data)
    return data


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda d: d.update(snapshot_version=2), "unsupported_snapshot"),
        (lambda d: d.pop("attempts"), "invalid_snapshot"),
        (lambda d: d.update(exercise_run_id="nope"), "invalid_exercise_run_id"),
        (lambda d: d["endpoints"][0].update(method="TRACE"), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(seq=5), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(fingerprint="0" * 63), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(fingerprint=None), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(technique="Bad Label"), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(technique=3), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(outcome="succeeded"), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(method="TRACE"), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(url="http://juice-shop.lab:3000/x"), "invalid_snapshot"),
        (lambda d: d["attempts"][0].update(payload="kept?"), "invalid_snapshot"),
        (lambda d: d.update(attempts=None), "invalid_snapshot"),
    ],
)
def test_a_tampered_snapshot_is_refused(memory, change, code) -> None:
    with pytest.raises(MemoryStoreError) as err:
        MemoryStore.from_snapshot(_tampered(memory, change), SecretStore())
    assert err.value.code == code


def test_restored_state_respects_the_caps(memory) -> None:
    data = filled(memory).snapshot()
    with pytest.raises(MemoryStoreError, match="memory_full"):
        MemoryStore.from_snapshot(data, SecretStore(), max_attempts=1)
    with pytest.raises(MemoryStoreError, match="invalid_snapshot"):
        MemoryStore.from_snapshot("not a snapshot", SecretStore())


# ---- canonical fingerprint ----------------------------------------------------------------


def test_canonical_hashing_is_exactly_poc_digests_approach() -> None:
    poc = PocReplay.model_validate(load_json(FIXTURE_DIR / "poc_chain_idor.json"))
    data = poc.model_dump(
        mode="json",
        exclude={
            "replay": True,
            "created_at": True,
            "control_check": {"result", "auth_validated", "target_reachable"},
        },
    )
    assert canonical_sha256(data) == poc_digest(poc)


def test_canonical_json_is_key_order_independent_and_unicode_preserving() -> None:
    assert canonical_json({"b": 1, "a": ["ü", None]}) == canonical_json({"a": ["ü", None], "b": 1})
    assert canonical_json({"b": 1, "a": "ü"}) == '{"a":"ü","b":1}'.encode()


def test_payload_fingerprints_are_stable_and_distinct() -> None:
    url = "http://juice-shop.lab:3000/search"
    base = payload_fingerprint("GET", url, {"q": "x"})
    assert (
        base
        == payload_fingerprint(HttpMethod.GET, url, {"q": "x"})
        == payload_fingerprint("get", url, {"q": "x"})
    )
    assert (
        len(
            {
                base,
                payload_fingerprint("POST", url, {"q": "x"}),
                payload_fingerprint("GET", url + "/", {"q": "x"}),
                payload_fingerprint("GET", url, {"q": "y"}),
                payload_fingerprint("GET", url, "x"),
            }
        )
        == 5
    )
    # pinned: a change of the input layout must bump FINGERPRINT_VERSION
    assert base == canonical_sha256({"v": 1, "method": "GET", "url": url, "payload": {"q": "x"}})


@pytest.mark.parametrize(
    ("method", "url", "payload", "message"),
    [
        ("TRACE", "http://juice-shop.lab:3000/", "x", "method"),
        (None, "http://juice-shop.lab:3000/", "x", "method"),
        ("GET", "juice-shop.lab/search", "x", "absolute"),
        ("GET", None, "x", "absolute"),
        ("GET", "http://juice-shop.lab:3000/", b"bytes", "plain JSON"),
        ("GET", "http://juice-shop.lab:3000/", float("inf"), "plain JSON"),
    ],
)
def test_fingerprint_input_is_validated(method, url, payload, message) -> None:
    with pytest.raises(FingerprintError, match=message):
        payload_fingerprint(method, url, payload)


# ---- package boundary ---------------------------------------------------------------------


def test_the_orchestrator_depends_only_on_approved_packages() -> None:
    allowed = (
        "red_team.models",
        "red_team.scope",
        "red_team.reporting.secrets",
        "red_team.verification",
        "red_team.orchestrator",
    )
    folder = Path(orchestrator_pkg.__file__).parent
    for source in folder.glob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("red_team"):
                assert node.module.startswith(allowed), (source.name, node.module)
            if isinstance(node, ast.Import):
                assert not any(a.name.startswith("red_team") for a in node.names)


def test_endpoint_model_is_the_asm_one() -> None:
    assert Endpoint.__module__ == "red_team.models.asm"
