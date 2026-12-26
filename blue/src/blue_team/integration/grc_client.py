"""GRC client for Blue: API-01, EX-01 (active exercise), API-03R (findings), API-04.

* Every request carries ``X-Service-Token`` (``BLUE_SERVICE_TOKEN``); the token is never
  logged.
* Timeouts: 500 ms for API-01/EX-01 reads, 5 s for API-03R and POSTs (STD s.4).
* On a network failure or 5xx: retry after 1 s, then 3 s; then the incident is
  **queued** in ``outbox.jsonl`` and resent by later syncs (STD s.1 resilience).
* API-04 delivery outcomes:

  - 200/201 delivered; 409 (same or lower revision) GRC keeps its record, nothing to resend.
  - network error, timeout, 5xx, 408, 425: queued; the first resend is on the next sync,
    then the wait doubles from 5 s up to 60 s. The message is never dropped.
  - 429: queued; waits for ``Retry-After`` (at most 1 h), else the same backoff.
  - any other answer (422, 401, 403, 404 ...): **dead-lettered** to ``outbox.dead.jsonl``
    with status, reason and time, and not retried. After fixing the cause,
    ``python -m blue_team requeue`` sends them again.

Standalone mode uses :class:`FixtureGrc` instead: same methods, reading fixtures and
writing what would have been sent to ``state/sent_incidents.jsonl``.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

from blue_team.events import UUID4_RE

log = logging.getLogger(__name__)

DELIVERED = (200, 201, 409)
TRANSIENT = (408, 425, 429)  # besides 5xx and network failures
BACKOFF_BASE_SEC, BACKOFF_MAX_SEC, RETRY_AFTER_MAX_SEC = 5.0, 60.0, 3600.0


@dataclass
class PostResult:
    status: int | None
    body: dict | None
    queued: bool = False
    error: str | None = None
    dead_lettered: bool = False


class GrcError(RuntimeError):
    pass


class HttpGrc:
    def __init__(self, base_url: str, token: str, outbox: Path, *, read_timeout: float = 0.5,
                 post_timeout: float = 5.0, backoff: tuple[float, ...] = (1.0, 3.0), sleep=time.sleep,
                 opener=urllib.request.urlopen, clock=time.time):
        self.base = base_url.rstrip("/")
        self._token = token
        self.outbox = outbox
        self.read_timeout = read_timeout
        self.post_timeout = post_timeout
        self.backoff = backoff
        self.sleep = sleep
        self.opener = opener
        self.clock = clock
        self.dead_letters = outbox.with_name(outbox.stem + ".dead.jsonl")
        self._retry_after: float | None = None

    def __repr__(self) -> str:  # never print the token
        return f"HttpGrc(base={self.base!r})"

    def _request(self, method: str, path: str, body: dict | None, timeout: float) -> tuple[int, dict | list | None]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"X-Service-Token": self._token, "Content-Type": "application/json",
                                              "Accept": "application/json"})
        self._retry_after = None
        try:
            with self.opener(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            self._retry_after = self._seconds((e.headers or {}).get("Retry-After"))
            raw = e.read()
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = None
            return e.code, parsed

    def _seconds(self, value: str | None) -> float | None:
        """Retry-After is either seconds or an HTTP date."""
        if not value:
            return None
        try:
            wait = float(value)
        except ValueError:
            try:
                wait = parsedate_to_datetime(value).timestamp() - self.clock()
            except (TypeError, ValueError):
                return None
        return min(max(wait, 0.0), RETRY_AFTER_MAX_SEC)

    def _with_retry(self, method: str, path: str, body: dict | None, timeout: float):
        last: Exception | None = None
        for attempt in range(len(self.backoff) + 1):
            try:
                status, data = self._request(method, path, body, timeout)
                if status < 500:
                    return status, data
                last = GrcError(f"HTTP {status}")
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = e
            if attempt < len(self.backoff):
                self.sleep(self.backoff[attempt])
        raise GrcError(f"{method} {path} failed after retries: {last}")

    # -- reads
    def assets(self) -> list[dict]:
        status, data = self._with_retry("GET", "/api/v1/assets/profile", None, self.read_timeout)
        if status != 200:
            raise GrcError(f"API-01 returned {status}")
        return data if isinstance(data, list) else [data]

    def active_exercise(self) -> str | None:
        status, data = self._with_retry("GET", "/api/v1/exercises/active", None, self.read_timeout)
        if status == 404:
            return None
        if status != 200 or not isinstance(data, dict) or not UUID4_RE.match(str(data.get("exercise_run_id"))):
            raise GrcError(f"EX-01 returned {status}")
        return data["exercise_run_id"]

    def findings(self, exercise_run_id: str, since: str | None = None, limit: int = 100) -> list[dict]:
        """API-03R: list (oldest first) then fetch each finding (the list has no SARIF/full PoC)."""
        q = {"exercise_run_id": exercise_run_id, "limit": str(min(limit, 500))}
        if since:
            q["since"] = since
        status, data = self._with_retry("GET", "/api/v1/findings?" + urllib.parse.urlencode(q), None, self.post_timeout)
        if status != 200 or not isinstance(data, dict):
            raise GrcError(f"API-03R returned {status}")
        return list(data.get("items", []))

    # -- writes
    def post_incident(self, payload: dict, attempts: int = 0) -> PostResult:
        """``attempts``: how many times this queued message has already failed."""
        self._retry_after = None
        try:
            status, data = self._with_retry("POST", "/api/v1/incidents", payload, self.post_timeout)
        except GrcError as e:
            self.queue(payload, attempts + 1)
            return PostResult(None, None, queued=True, error=str(e))
        body = data if isinstance(data, dict) else None
        if status in DELIVERED:
            return PostResult(status, body)
        error = f"rejected with HTTP {status}"
        if status in TRANSIENT:
            wait = self._retry_after
            if status == 429 and wait is None:  # rate limited: never straight away
                wait = min(BACKOFF_BASE_SEC * 2 ** min(attempts, 10), BACKOFF_MAX_SEC)
            self.queue(payload, attempts + 1, wait)
            return PostResult(status, body, queued=True, error=error)
        self.dead_letter(payload, status, (body or {}).get("error") or data or error, attempts + 1)
        return PostResult(status, body, error=error, dead_lettered=True)

    @staticmethod
    def _append(path: Path, entry: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def queue(self, payload: dict, attempts: int = 1, retry_after: float | None = None) -> None:
        if retry_after is None:  # first resend at the next sync, then 5, 10, 20, 40, 60 s
            retry_after = 0.0 if attempts < 2 else min(BACKOFF_BASE_SEC * 2 ** min(attempts - 2, 10), BACKOFF_MAX_SEC)
        self._append(self.outbox, {"payload": payload, "attempts": attempts, "not_before": self.clock() + retry_after})

    def dead_letter(self, payload, status: int | None, reason, attempts: int) -> None:
        log.warning("GRC delivery dead-lettered: status=%s file=%s", status, self.dead_letters)
        self._append(self.dead_letters, {
            "dead_lettered_at": datetime.fromtimestamp(self.clock(), UTC).isoformat(),
            "status": status, "reason": reason, "attempts": attempts, "payload": payload})

    def requeue_dead_letters(self) -> int:
        """Send dead-lettered messages again, after the cause was fixed. The file is kept, renamed."""
        if not self.dead_letters.is_file():
            return 0
        done = self.dead_letters.with_name(f"{self.dead_letters.stem}.requeued-{int(self.clock() * 1000)}.jsonl")
        self.dead_letters.replace(done)
        count = 0
        for line in done.read_text(encoding="utf-8").splitlines():
            try:
                payload = json.loads(line)["payload"]
                payload["incident_id"], payload["revision"]
            except (ValueError, KeyError, TypeError):
                continue  # an unreadable line stays in the renamed file
            self.queue(payload)
            count += 1
        return count

    def _entry(self, line: str) -> dict | None:
        """One queued message. A bare payload is the format written by earlier versions."""
        try:
            doc = json.loads(line)
            entry = doc if "payload" in doc else {"payload": doc, "attempts": 0, "not_before": 0}
            entry["payload"]["incident_id"], entry["payload"]["revision"] + 0
            return entry
        except (ValueError, KeyError, TypeError):
            self.dead_letter(line, None, "unreadable outbox line", 0)
            return None

    def flush_outbox(self) -> int:
        """Resend the messages that are due; returns how many GRC accepted."""
        # Move the queue aside first: it survives a crash, and failed posts re-queue cleanly.
        sending = self.outbox.with_name(self.outbox.name + ".sending")
        if self.outbox.is_file():
            with sending.open("a", encoding="utf-8") as fh:
                fh.write(self.outbox.read_text(encoding="utf-8"))
            self.outbox.unlink()
        if not sending.is_file():
            return 0
        # Keep only the highest revision per incident: GRC keeps the highest anyway.
        latest: dict[str, dict] = {}
        for line in sending.read_text(encoding="utf-8").splitlines():
            entry = self._entry(line) if line.strip() else None
            if entry is None:
                continue
            key = entry["payload"]["incident_id"]
            if key not in latest or entry["payload"]["revision"] >= latest[key]["payload"]["revision"]:
                latest[key] = entry
        sent = 0
        for entry in latest.values():
            if entry.get("not_before", 0) > self.clock():
                self._append(self.outbox, entry)
                continue
            result = self.post_incident(entry["payload"], entry.get("attempts", 0))
            sent += not (result.queued or result.dead_lettered)
        sending.unlink()
        return sent


class FixtureGrc:
    """Standalone Mode (A-04): no network, same interface."""

    def __init__(self, fixtures_dir: Path, sent_log: Path, exercise_run_id: str,
                 shared_fixtures: Path | None = None):
        self.fixtures_dir = fixtures_dir
        self.sent_log = sent_log
        self.exercise_run_id = exercise_run_id
        self.shared = shared_fixtures
        self._stored: dict[str, int] = {}

    def assets(self) -> list[dict]:
        for p in (self.fixtures_dir / "grc" / "assets.json", self.fixtures_dir / "api01_assets.json"):
            if p.is_file():
                return json.loads(p.read_text(encoding="utf-8"))
        raise GrcError(f"no asset fixture in {self.fixtures_dir}")

    def active_exercise(self) -> str:
        return self.exercise_run_id

    def findings(self, exercise_run_id: str, since: str | None = None, limit: int = 100) -> list[dict]:
        """Red's PoC fixtures, presented as API-03R items ({finding_id, asset_id, poc})."""
        out = []
        red_dir = (self.shared / "red") if self.shared else None
        if red_dir and red_dir.is_dir():
            for p in sorted(red_dir.glob("poc_*.json")):
                poc = json.loads(p.read_text(encoding="utf-8"))
                if poc.get("exercise_run_id") == exercise_run_id and (poc.get("replay") or {}).get("status") == "verified":
                    out.append({"finding_id": poc["finding_id"], "asset_id": poc["asset_id"],
                                "title": poc["vulnerability"]["name"], "poc": poc})
        return out[:limit]

    def post_incident(self, payload: dict) -> PostResult:
        prev = self._stored.get(payload["incident_id"])
        if prev is not None and payload["revision"] <= prev:
            return PostResult(409, {"status": "duplicate"})
        self._stored[payload["incident_id"]] = payload["revision"]
        self.sent_log.parent.mkdir(parents=True, exist_ok=True)
        with self.sent_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
        return PostResult(201 if prev is None else 200,
                          {"incident_id": payload["incident_id"], "exercise_run_id": payload["exercise_run_id"],
                           "status": "accepted" if prev is None else "updated", "residual_risk_updated":
                           payload["containment_status"] == "executed"})

    def flush_outbox(self) -> int:
        return 0
