"""EX-01 active-exercise read against a mock GRC (reusing the API-01 harness). Offline.

Red calls GET /api/v1/exercises/active before a campaign; a 404 means nothing is active and
Red must refuse lab traffic, so it surfaces distinctly and is not retried. A 5xx/timeout is
retried on the shared read deadline; a malformed 200 is a contract error."""

from __future__ import annotations

import httpx
import pytest

from red_team.grc import (
    EX01_ACTIVE_PATH,
    SERVICE_AUTH_HEADER,
    ActiveExercise,
    GrcInvalidResponseError,
    GrcRejectedError,
    GrcUnavailableError,
    NoActiveExerciseError,
)
from tests.unit.test_grc_api01_client import BASE, TOKEN, harness

RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"  # the standalone fixture exercise id


def active(**overrides) -> httpx.Response:
    body = {
        "exercise_run_id": RUN_ID,
        "name": "Q4 purple exercise",
        "status": "active",
        "started_at": "2026-12-17T09:00:00Z",
    } | overrides
    return httpx.Response(200, json=body)


def test_active_exercise_is_read_in_one_request() -> None:
    h = harness(active())
    exercise = h.client.fetch_active_exercise()
    assert exercise == ActiveExercise(
        RUN_ID, "Q4 purple exercise", "active", "2026-12-17T09:00:00Z"
    )
    assert len(h.server.requests) == 1 and h.sleeps == []


def test_the_request_carries_the_token_to_the_active_path() -> None:
    h = harness(active())
    h.client.fetch_active_exercise()
    req = h.server.requests[0]
    assert str(req.url) == f"{BASE}{EX01_ACTIVE_PATH}"
    assert req.headers[SERVICE_AUTH_HEADER] == TOKEN


def test_a_404_means_no_active_exercise_and_is_not_retried() -> None:
    h = harness(httpx.Response(404, json={"error": {"code": "not_found"}}))
    with pytest.raises(NoActiveExerciseError):
        h.client.fetch_active_exercise()
    assert len(h.server.requests) == 1 and h.sleeps == []


def test_another_4xx_propagates_as_a_rejection_not_no_active() -> None:
    h = harness(httpx.Response(403, json={"error": {"code": "forbidden"}}))
    with pytest.raises(GrcRejectedError) as exc:
        h.client.fetch_active_exercise()
    assert exc.value.status == 403 and len(h.server.requests) == 1


@pytest.mark.parametrize("status", [500, 503])
def test_a_5xx_is_retried_then_unavailable(status: int) -> None:
    h = harness(httpx.Response(status))
    with pytest.raises(GrcUnavailableError):
        h.client.fetch_active_exercise()
    assert len(h.server.requests) == 3 and h.sleeps == [1.0, 3.0]


def test_a_transient_failure_then_success() -> None:
    h = harness(httpx.ConnectError("boom"), active())
    assert h.client.fetch_active_exercise().exercise_run_id == RUN_ID
    assert len(h.server.requests) == 2 and h.sleeps == [1.0]


@pytest.mark.parametrize(
    "reply",
    [
        active(status="ended"),  # not active
        active(exercise_run_id="not-a-uuid"),  # bad id
        httpx.Response(200, json=["not", "an", "object"]),  # not an object
        httpx.Response(200, content=b"not json", headers={"content-type": "application/json"}),
    ],
)
def test_a_malformed_active_body_is_a_contract_error(reply: httpx.Response) -> None:
    h = harness(reply)
    with pytest.raises(GrcInvalidResponseError):
        h.client.fetch_active_exercise()


def test_a_missing_name_defaults_to_empty_but_keeps_the_id() -> None:
    h = harness(httpx.Response(200, json={"exercise_run_id": RUN_ID, "status": "active"}))
    exercise = h.client.fetch_active_exercise()
    assert (
        exercise.exercise_run_id == RUN_ID and exercise.name == "" and exercise.started_at is None
    )
