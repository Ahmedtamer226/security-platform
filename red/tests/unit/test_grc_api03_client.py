"""API-03 finding POST against a mock GRC (httpx.MockTransport; no sockets, no real waits).

The clock and sleep are injected (reused from the API-01 harness): the fake clock drives the
5 s deadline and the recorded sleeps prove the 1 s / 3 s retries. 201 and 409 are terminal
successes; 4xx is a terminal rejection; only an unavailable GRC queues to disk. The service
token is never logged and never written to the queue.
"""

from __future__ import annotations

import logging

import httpx
import pytest

from red_team.grc import (
    API03_PATH,
    SERVICE_AUTH_HEADER,
    FindingQueue,
    GrcRejectedError,
    GrcUnavailableError,
    PostOutcome,
    flush_queue,
    submit_finding,
)
from red_team.models.poc import PocReplay
from red_team.reporting.export_guard import prepare_for_queue
from red_team.reporting.finding_builder import build_finding
from red_team.reporting.secrets import SecretStore
from tests.conftest import FIXTURE_DIR, load_json
from tests.unit.test_grc_api01_client import BASE, TOKEN, Harness, Server, TrickleStream, harness


def finding_bytes() -> bytes:
    poc = PocReplay.model_validate(load_json(FIXTURE_DIR / "findings_sample.json")["poc"])
    return prepare_for_queue(build_finding(poc), SecretStore())


FINDING_ID = "05a4e0bf-aab6-4cb0-8dc8-10760da7b7d7"  # the sample finding's id


def _accepted(status: int = 201) -> httpx.Response:
    return httpx.Response(
        status, json={"finding_id": FINDING_ID, "exercise_run_id": "x", "status": "accepted"}
    )


def _error(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"error": {"code": code}})


# ---- the POST itself ----------------------------------------------------------------------


def test_a_201_is_an_accepted_outcome_with_one_request() -> None:
    h = harness(_accepted(201))
    outcome = h.client.post_finding(finding_bytes())
    assert outcome == PostOutcome("accepted", FINDING_ID)
    assert len(h.server.requests) == 1 and h.sleeps == []


def test_the_request_carries_the_token_body_and_content_type() -> None:
    h = harness(_accepted(201))
    data = finding_bytes()
    h.client.post_finding(data)
    req = h.server.requests[0]
    assert req.method == "POST" and str(req.url) == f"{BASE}{API03_PATH}"
    assert req.headers[SERVICE_AUTH_HEADER] == TOKEN
    assert req.headers["content-type"] == "application/json"
    assert req.content == data  # the export-guarded bytes are sent unchanged


def test_a_409_duplicate_is_terminal_and_not_retried() -> None:
    h = harness(_accepted(409))
    outcome = h.client.post_finding(finding_bytes())
    assert outcome == PostOutcome("duplicate", FINDING_ID)
    assert len(h.server.requests) == 1 and h.sleeps == []


@pytest.mark.parametrize(
    ("status", "code"), [(422, "schema_invalid"), (422, "not_verified"), (403, "forbidden")]
)
def test_a_4xx_is_rejected_without_retry(status: int, code: str) -> None:
    h = harness(_error(status, code))
    with pytest.raises(GrcRejectedError) as exc:
        h.client.post_finding(finding_bytes())
    assert exc.value.status == status and exc.value.code == code
    assert len(h.server.requests) == 1 and h.sleeps == []


@pytest.mark.parametrize("status", [500, 502, 503])
def test_a_5xx_is_retried_then_unavailable(status: int) -> None:
    h = harness(httpx.Response(status))
    with pytest.raises(GrcUnavailableError):
        h.client.post_finding(finding_bytes())
    assert len(h.server.requests) == 3 and h.sleeps == [1.0, 3.0]


def test_a_transient_failure_then_success_retries() -> None:
    h = harness(httpx.ConnectError("boom"), _accepted(201))
    assert h.client.post_finding(finding_bytes()).status == "accepted"
    assert len(h.server.requests) == 2 and h.sleeps == [1.0]


def test_a_body_trickled_past_five_seconds_is_a_timeout_and_is_retried() -> None:
    server = Server()
    h = Harness(server)
    slow = httpx.Response(201, stream=TrickleStream(b'{"x": 1}', h.clock, step_s=2.0))  # 4 x 2 s
    server.replies = [slow, _accepted(201)]  # attempt 1 blows the 5 s deadline, attempt 2 is ok
    assert h.client.post_finding(finding_bytes()).status == "accepted"
    assert len(server.requests) == 2 and h.sleeps == [1.0]


def test_a_timeout_is_retried_then_unavailable() -> None:
    h = harness(httpx.ReadTimeout("slow"))
    with pytest.raises(GrcUnavailableError):
        h.client.post_finding(finding_bytes())
    assert len(h.server.requests) == 3 and h.sleeps == [1.0, 3.0]


def test_an_unexpected_status_is_an_invalid_response() -> None:
    from red_team.grc import GrcInvalidResponseError

    h = harness(httpx.Response(200))  # API-03 answers 201/409/422, never 200
    with pytest.raises(GrcInvalidResponseError):
        h.client.post_finding(finding_bytes())
    assert len(h.server.requests) == 1  # not retried


def test_a_201_without_an_echoed_id_still_succeeds() -> None:
    h = harness(httpx.Response(201, json={"status": "accepted"}))
    outcome = h.client.post_finding(finding_bytes())
    assert outcome == PostOutcome("accepted", None)


def test_non_bytes_is_refused() -> None:
    h = harness(_accepted(201))
    with pytest.raises(TypeError, match="export-guarded finding bytes"):
        h.client.post_finding("not bytes")  # type: ignore[arg-type]


# ---- the token never leaks ----------------------------------------------------------------


def test_the_token_is_never_logged(caplog) -> None:
    h = harness(_accepted(201))
    with caplog.at_level(logging.DEBUG):
        h.client.post_finding(finding_bytes())
    assert TOKEN not in caplog.text


# ---- the on-disk retry queue --------------------------------------------------------------


def test_enqueue_writes_one_file_keyed_by_finding_id_without_the_token(tmp_path) -> None:
    queue = FindingQueue(tmp_path)
    data = finding_bytes()
    path = queue.enqueue(data)
    assert path.name == f"{FINDING_ID}.json"
    assert queue.pending() == [path]
    assert TOKEN.encode() not in path.read_bytes()  # the token is a header, never in a Finding
    queue.enqueue(data)  # same finding again overwrites, not duplicates
    assert queue.pending() == [path]


def test_submit_queues_when_grc_is_unavailable_and_returns_none(tmp_path) -> None:
    h = harness(httpx.Response(503))
    queue = FindingQueue(tmp_path)
    assert submit_finding(h.client, queue, finding_bytes()) is None
    assert [p.name for p in queue.pending()] == [f"{FINDING_ID}.json"]


def test_submit_returns_the_outcome_and_queues_nothing_on_success(tmp_path) -> None:
    h = harness(_accepted(201))
    queue = FindingQueue(tmp_path)
    assert submit_finding(h.client, queue, finding_bytes()).status == "accepted"
    assert queue.pending() == []


def test_a_rejection_propagates_and_is_not_queued(tmp_path) -> None:
    h = harness(_error(422, "schema_invalid"))
    queue = FindingQueue(tmp_path)
    with pytest.raises(GrcRejectedError):
        submit_finding(h.client, queue, finding_bytes())
    assert queue.pending() == []


def test_flush_resends_a_queued_finding_and_clears_it(tmp_path) -> None:
    queue = FindingQueue(tmp_path)
    queue.enqueue(finding_bytes())
    h = harness(_accepted(201))
    assert flush_queue(h.client, queue) == 1
    assert queue.pending() == []


def test_flush_stops_while_grc_is_still_down(tmp_path) -> None:
    queue = FindingQueue(tmp_path)
    queue.enqueue(finding_bytes())
    h = harness(httpx.Response(503))
    assert flush_queue(h.client, queue) == 0
    assert len(queue.pending()) == 1  # kept for the next flush


def test_flush_sets_aside_a_payload_grc_rejects(tmp_path) -> None:
    queue = FindingQueue(tmp_path)
    queue.enqueue(finding_bytes())
    h = harness(_error(422, "schema_invalid"))
    assert flush_queue(h.client, queue) == 0
    assert queue.pending() == []  # no longer pending
    assert (tmp_path / "rejected" / f"{FINDING_ID}.json").exists()
