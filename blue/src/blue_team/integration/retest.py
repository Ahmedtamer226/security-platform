"""M07-04 virtual-patch validation: replay Red's PoC after containment.

Flow:

1. Get the verified findings of the exercise from GRC (API-03R) - Blue never talks to Red.
2. Pick the findings of the incident's asset (``related_finding_ids``).
3. Deploy a finding-specific virtual patch (exact exploited path) if SOAR is allowed to.
4. Replay each PoC **from Blue's side of the lab proxy** and read the result with the
   shared outcome table (STD s.5):

   * ``vulnerable``  - every success assertion holds, no failure assertion fires,
     control check passes
   * ``patched``     - at least one success assertion fails AND the control check passes
   * ``inconclusive`` - anything else (blocked login, failed control check, timeout...)

5. Report ``poc_retests[]`` in the incident (``patched`` only with ``control_check: passed``).

Two replayers implement the same interface:

* :class:`RedLibraryReplayer` - Ahmed's shared replay engine
  (``red_team.verification.replay``), used when that package and ``httpx`` are installed
  and a lab transport is approved. Same code for Red and Blue = same verdicts.
* :class:`LabTwinReplayer` - a deterministic *lab twin* for Standalone Mode and tests:
  the target answers as the PoC says a vulnerable target answers, unless the current
  ``containment.json`` (matched by :func:`blue_team.soar.vpatch.blocked`, the same logic
  the nginx proxy uses) blocks the request. It never sends a packet, so its verdict is a
  prediction: the service logs it and never reports it in ``poc_retests[]``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from blue_team.soar.vpatch import blocked
from blue_team.timeutil import fmt_utc, now_utc

BLUE_LAB_IP = "172.20.0.11"  # Blue's address on the lab network (STD s.8)


@dataclass
class RetestOutcome:
    poc_id: str
    finding_id: str
    result: str          # vulnerable | patched | inconclusive
    control_check: str   # passed | failed
    reason: str | None
    retested_at: str
    replayer: str

    def contract(self) -> dict:
        return {"poc_id": self.poc_id, "finding_id": self.finding_id, "result": self.result,
                "control_check": self.control_check, "retested_at": self.retested_at}


class Replayer(Protocol):
    name: str

    def replay(self, poc: dict, *, exercise_run_id: str) -> RetestOutcome: ...


def decide(success: list[bool | None], failure: list[bool | None], control_ok: bool) -> tuple[str, str | None]:
    """Shared outcome rule. ``None`` = could not be evaluated."""
    if not control_ok:
        return "inconclusive", "control_check_failed"
    if any(v is None for v in success + failure):
        return "inconclusive", "evidence_unavailable"
    fail_fired = any(failure)
    if all(success) and not fail_fired:
        return "vulnerable", None
    if all(success) and fail_fired:
        return "inconclusive", "contradictory_evidence"
    return "patched", None


# ---------------------------------------------------------------------------------- twin

def _set_json_path(path: str | None, value: Any) -> dict:
    """Build a JSON body where ``$.a.b`` == value."""
    if not path or not path.startswith("$."):
        return {}
    keys = path[2:].split(".")
    doc: dict = {}
    cur = doc
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value
    return doc


def _get_json_path(doc: Any, path: str | None) -> Any:
    if not path or not path.startswith("$."):
        return None
    cur = doc
    for k in path[2:].split("."):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def _vulnerable_value(assertions: list[dict], step_id: str, json_path: str | None, default: Any) -> Any:
    for a in assertions:
        if a.get("step_id") == step_id and a.get("subject") == "json_path_value" and a.get("json_path") == json_path:
            v = a.get("value")
            if a.get("op") == "eq":
                return v
            if a.get("op") == "ne":
                return (v + 1) if isinstance(v, int) else f"not-{v}"
    return default


class LabTwinReplayer:
    name = "lab-twin"
    simulated = True  # a prediction, not evidence about the target

    def __init__(self, rules_provider, src_ip: str = BLUE_LAB_IP):
        self.rules_provider = rules_provider  # () -> list[rule dict] (current containment.json)
        self.src_ip = src_ip

    def _respond(self, poc: dict, step: dict, rules: list[dict], is_control: bool = False) -> dict:
        url = urlsplit(step["url"])
        uri = url.path + (f"?{url.query}" if url.query else "")
        rid = blocked(rules, src_ip=self.src_ip, host=url.hostname or "", request_uri=uri)
        if rid:
            return {"status": 403, "body": "Request blocked by lab proxy", "json": None, "blocked": True,
                    "elapsed_ms": 3}
        exp = step.get("expected") or {}
        status = exp.get("status", 200)
        sid = step.get("step_id", "control")
        success = (poc.get("assertions") or {}).get("success", [])
        doc = _set_json_path(exp.get("json_path"),
                             _vulnerable_value(success, sid, exp.get("json_path"), "synthetic-token"))
        for name, jp in (step.get("extract") or {}).items():
            if _get_json_path(doc, jp) is None:
                doc = _merge(doc, _set_json_path(jp, f"synthetic-{name}"))
        for a in success:  # make sure every json_path_value assertion has a vulnerable value
            if a.get("step_id") == sid and a.get("subject") == "json_path_value":
                doc = _merge(doc, _set_json_path(a["json_path"], _vulnerable_value(success, sid, a["json_path"], None)))
        body = json.dumps(doc) + " " + (exp.get("body_contains") or "")
        slow = max([a["value"] + 1 for a in success if a.get("step_id") == sid and a.get("subject") == "elapsed_ms"
                    and a.get("op") == "gt"] or [12])
        return {"status": status, "body": body, "json": doc, "blocked": False, "elapsed_ms": slow}

    @staticmethod
    def _check(a: dict, resp: dict) -> bool | None:
        subj, op, val = a.get("subject"), a.get("op"), a.get("value")
        if subj == "status":
            actual = resp["status"]
        elif subj == "body_contains":
            actual = resp["body"]
            return (str(val) in actual) if op in ("contains", "eq") else (str(val) not in actual)
        elif subj == "json_path_value":
            actual = _get_json_path(resp["json"], a.get("json_path"))
            if actual is None:
                # Same rule as Red's engine: an absent value never satisfies any
                # assertion (ne included), so a missing field cannot look like proof.
                return False
        elif subj == "evidence_observed":
            actual = not resp["blocked"]  # twin truth: the exploit reached the vulnerable code
        elif subj == "elapsed_ms":
            actual = resp["elapsed_ms"]
        else:
            return None
        if op == "eq":
            return actual == val
        if op == "ne":
            return actual != val
        if op == "gt":
            return actual is not None and actual > val
        if op == "lt":
            return actual is not None and actual < val
        if op == "contains":
            return str(val) in str(actual)
        if op == "not_contains":
            return str(val) not in str(actual)
        return None

    def replay(self, poc: dict, *, exercise_run_id: str) -> RetestOutcome:
        rules = list(self.rules_provider())
        responses: dict[str, dict] = {}
        login = (poc.get("auth") or {}).get("login_step")
        reason = None
        for step in poc.get("steps", []):
            resp = self._respond(poc, step, rules)
            responses[step["step_id"]] = resp
            is_setup = step["step_id"] == login or any(step["step_id"] in s.get("depends_on", [])
                                                        for s in poc["steps"])
            if is_setup and resp["status"] != (step.get("expected") or {}).get("status", 200):
                reason = "auth_failed" if step["step_id"] == login else "setup_failed"
                break
        cc = poc.get("control_check") or {}
        bench = cc.get("benign_request")
        control_ok = False
        if bench and reason is None:
            cresp = self._respond(poc, {"url": bench["url"], "expected": cc.get("expected")}, rules, True)
            exp = cc.get("expected") or {}
            control_ok = (cresp["status"] == exp.get("status", 200)
                          and (not exp.get("body_contains") or exp["body_contains"] in cresp["body"]))
        if reason:
            result = "inconclusive"
        else:
            asr = poc.get("assertions") or {}
            succ = [self._check(a, responses[a["step_id"]]) if a["step_id"] in responses else None
                    for a in asr.get("success", [])]
            fail = [self._check(a, responses[a["step_id"]]) if a["step_id"] in responses else None
                    for a in asr.get("failure", [])]
            result, reason = decide(succ, fail, control_ok)
        return RetestOutcome(poc["poc_id"], poc["finding_id"], result, "passed" if control_ok else "failed",
                             reason, fmt_utc(now_utc()), self.name)


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(out.get(k), dict) and isinstance(v, dict) else v
    return out


# ------------------------------------------------------------------------- Red library

class RedLibraryReplayer:
    """Adapter to Ahmed's shared replay engine (``red_team.verification.replay``).

    ``transport_factory`` returns the transport Red's engine accepts. In Red's milestone R1
    that is an ``httpx.MockTransport`` only; when the pinned lab transport is approved the
    same adapter passes it unchanged. ``guard`` is a ``red_team.scope.ScopeGuard`` built
    from ``/shared/config/scope.yaml``, so every retest step is scope-checked.
    """

    name = "red-replay-library"

    def __init__(self, guard, transport_factory, probe=None, *, live: bool = False):
        from red_team.models.poc import PocReplay  # noqa: F401 - fail early if not installed
        self.guard = guard
        self.transport_factory = transport_factory
        self.probe = probe
        # False keeps this adapter itself safe by default (an httpx.MockTransport only);
        # Blue sets this True only when BLUE_LIVE_REPLAY opts into the approved lab
        # transport (red_team.scope.require_replay_transport enforces the same gate Red
        # uses for its own live runs).
        self.live = live

    def replay(self, poc: dict, *, exercise_run_id: str) -> RetestOutcome:
        from red_team.models.poc import PocReplay
        from red_team.verification import replay as red_replay

        model = PocReplay.model_validate(poc)
        out = red_replay(model, guard=self.guard, transport=self.transport_factory(),
                         probe=self.probe, exercise_run_id=exercise_run_id, live=self.live)
        return RetestOutcome(str(model.poc_id), str(model.finding_id), str(out.result.value),
                             str(out.control_check.value), out.reason, fmt_utc(now_utc()), self.name)


# ----------------------------------------------------------------------- orchestration

def attack_paths(poc: dict) -> list[tuple[str, str]]:
    """(host, path) of the PoC steps that the success assertions test (not setup/login)."""
    ids = {a["step_id"] for a in (poc.get("assertions") or {}).get("success", [])}
    out = []
    for s in poc.get("steps", []):
        if s["step_id"] in ids:
            u = urlsplit(s["url"])
            if u.hostname and u.path:
                out.append((u.hostname, u.path))
    return out
