"""GRC client for Blue: API-01, EX-01 (active exercise), API-03R (findings), API-04.

* Every request carries ``X-Service-Token`` (``BLUE_SERVICE_TOKEN``); the token is never
  logged.
* Timeouts: 500 ms for API-01/EX-01 reads, 5 s for API-03R and POSTs (STD s.4).
* On a network failure or 5xx: retry after 1 s, then 3 s; then the incident is
  **queued** in ``outbox.jsonl`` and resent on the next start (STD s.1 resilience).
* Status handling for API-04: 201 (new), 200 (higher revision applied), 409 (same or
  lower revision: GRC keeps the stored record, nothing to resend), 422 (our payload is
  wrong: logged, not retried), 401/403 (configuration problem: logged, not retried).

Standalone mode uses :class:`FixtureGrc` instead: same methods, reading fixtures and
writing what would have been sent to ``state/sent_incidents.jsonl``.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from blue_team.events import UUID4_RE


@dataclass
class PostResult:
    status: int | None
    body: dict | None
    queued: bool = False
    error: str | None = None


class GrcError(RuntimeError):
    pass


class HttpGrc:
    def __init__(self, base_url: str, token: str, outbox: Path, *, read_timeout: float = 0.5,
                 post_timeout: float = 5.0, backoff: tuple[float, ...] = (1.0, 3.0), sleep=time.sleep,
                 opener=urllib.request.urlopen):
        self.base = base_url.rstrip("/")
        self._token = token
        self.outbox = outbox
        self.read_timeout = read_timeout
        self.post_timeout = post_timeout
        self.backoff = backoff
        self.sleep = sleep
        self.opener = opener

    def __repr__(self) -> str:  # never print the token
        return f"HttpGrc(base={self.base!r})"

    def _request(self, method: str, path: str, body: dict | None, timeout: float) -> tuple[int, dict | list | None]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"X-Service-Token": self._token, "Content-Type": "application/json",
                                              "Accept": "application/json"})
        try:
            with self.opener(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = None
            return e.code, parsed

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
    def post_incident(self, payload: dict) -> PostResult:
        try:
            status, data = self._with_retry("POST", "/api/v1/incidents", payload, self.post_timeout)
        except GrcError as e:
            self.queue(payload)
            return PostResult(None, None, queued=True, error=str(e))
        if status in (200, 201, 409):
            return PostResult(status, data if isinstance(data, dict) else None)
        return PostResult(status, data if isinstance(data, dict) else None, error=f"rejected with HTTP {status}")

    def queue(self, payload: dict) -> None:
        self.outbox.parent.mkdir(parents=True, exist_ok=True)
        with self.outbox.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")

    def flush_outbox(self) -> int:
        if not self.outbox.is_file():
            return 0
        pending = [json.loads(x) for x in self.outbox.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.outbox.unlink()
        # Keep only the highest revision per incident: GRC keeps the highest anyway.
        latest: dict[str, dict] = {}
        for p in pending:
            if p["incident_id"] not in latest or p["revision"] > latest[p["incident_id"]]["revision"]:
                latest[p["incident_id"]] = p
        sent = 0
        for p in latest.values():
            if not self.post_incident(p).queued:
                sent += 1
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
