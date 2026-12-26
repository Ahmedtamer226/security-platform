"""Outbox failure classes: transient answers back off, permanent refusals are dead-lettered."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from blue_team.integration.grc_client import HttpGrc


class _Ok:
    status = 201

    def read(self):
        return b"{}"

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class _Grc:
    """Answers per incident id: an int status, an exception, or 201."""

    def __init__(self, tmp_path):
        self.answers, self.headers, self.posted, self.now = {}, {}, [], 1000.0
        self.client = HttpGrc("http://grc", "t", tmp_path / "outbox.jsonl", opener=self.open,
                              sleep=lambda _s: None, clock=lambda: self.now)

    def open(self, req, timeout):
        key = json.loads(req.data)["incident_id"]
        self.posted.append(key)
        answer = self.answers.get(key, 201)
        if isinstance(answer, Exception):
            raise answer
        if answer >= 400:
            body = io.BytesIO(b'{"error": {"code": "schema_invalid", "field": "/resolved_at"}}')
            raise urllib.error.HTTPError(req.full_url, answer, "x", self.headers, body)
        return _Ok()

    def post(self, key, revision=1):
        return self.client.post_incident({"incident_id": key, "revision": revision})

    def queued(self):
        path = self.client.outbox
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def dead(self):
        path = self.client.dead_letters
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


@pytest.mark.parametrize("answer", [500, 503, 408, 429, urllib.error.URLError("refused"), TimeoutError()])
def test_transient_failures_are_queued_and_delivered_later(tmp_path, answer):
    grc = _Grc(tmp_path)
    grc.answers["a"] = answer
    assert grc.post("a").queued and len(grc.queued()) == 1 and not grc.dead()
    del grc.answers["a"]
    assert grc.client.flush_outbox() == (0 if answer == 429 else 1)


def test_backoff_doubles_and_is_capped(tmp_path):
    grc = _Grc(tmp_path)
    grc.answers["a"] = 503
    grc.post("a")
    waits = []
    for _ in range(8):
        waits.append(grc.queued()[0]["not_before"] - grc.now)
        calls = len(grc.posted)
        if waits[-1]:
            grc.now += waits[-1] - 0.1
            grc.client.flush_outbox()
            assert len(grc.posted) == calls  # not due yet: GRC is left alone
            grc.now += 0.1
        grc.client.flush_outbox()
    assert waits == [0, 5, 10, 20, 40, 60, 60, 60] and not grc.dead()


@pytest.mark.parametrize(("header", "wait"), [("120", 120.0), ("Thu, 01 Jan 1970 00:20:00 GMT", 200.0),
                                              ("999999", 3600.0), ("soon", 5.0)])
def test_429_waits_for_retry_after(tmp_path, header, wait):
    grc = _Grc(tmp_path)
    grc.answers["a"], grc.headers = 429, {"Retry-After": header}
    assert grc.post("a").queued
    assert grc.queued()[0]["not_before"] - grc.now == wait


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_permanent_refusals_are_dead_lettered_once_with_evidence(tmp_path, status):
    grc = _Grc(tmp_path)
    grc.answers["a"] = status
    result = grc.post("a")
    assert result.dead_lettered and not result.queued and not grc.queued()
    for _ in range(3):
        grc.now += 3600
        grc.client.flush_outbox()
    assert grc.posted == ["a"]
    [entry] = grc.dead()
    assert entry["status"] == status and entry["reason"]["field"] == "/resolved_at"
    assert entry["dead_lettered_at"].startswith("1970-01-01T") and entry["payload"]["incident_id"] == "a"


def test_409_is_neither_queued_nor_dead_lettered(tmp_path):
    grc = _Grc(tmp_path)
    grc.answers["a"] = 409
    result = grc.post("a")
    assert not (result.queued or result.dead_lettered) and not grc.queued() and not grc.dead()


def test_failed_and_unreadable_messages_do_not_block_valid_ones(tmp_path):
    grc = _Grc(tmp_path)
    grc.client.queue({"incident_id": "rejected", "revision": 1})
    with grc.client.outbox.open("a") as fh:
        fh.write("{truncated\n")
        fh.write(json.dumps({"incident_id": "old-format", "revision": 1}) + "\n")
    grc.client.queue({"incident_id": "down", "revision": 1})
    grc.client.queue({"incident_id": "good", "revision": 1})
    grc.answers.update(rejected=422, down=503)
    assert grc.client.flush_outbox() == 2 and {"old-format", "good"} <= set(grc.posted)
    assert [e["payload"]["incident_id"] for e in grc.queued()] == ["down"]
    assert [e["status"] for e in grc.dead()] == [None, 422]
    assert grc.dead()[0]["payload"] == "{truncated"
