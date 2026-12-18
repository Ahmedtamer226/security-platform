"""Lab-proxy driver: the live enforcement point in the lab (STD s.7-8).

Blue never touches Docker or other containers directly (no docker.sock). It writes
``containment.json`` on the shared ``lab-containment`` volume; the nginx lab proxy
reads it and applies the rules within five seconds (``lab/proxy/containment_sync.py``).

File format (owned by Blue, read-only for the proxy)::

    {"revision": 3, "updated_at": "...Z",
     "rules": [{"rule_id": "...", "action": "block_ip", "value": "172.20.0.10",
                "incident_id": "<uuid>", "created_at": "...Z"}]}

* ``block_ip`` / ``isolate_host`` -> the proxy answers 403 to that source IP
* ``virtual_patch`` (value ``host|/path``) -> requests to that path whose query or body
  carries attack payloads get 403; normal requests still pass (so PoC control checks
  still succeed and a retest can prove ``patched``)

Writes are atomic (temp file + rename) and the revision only goes up.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from blue_team.engine_ids import short_rule_id
from blue_team.soar.drivers.base import DriverResult
from blue_team.soar.intents import Action, ContainmentIntent, TargetKind
from blue_team.timeutil import fmt_utc, now_utc


class LabProxyDriver:
    name = "lab_proxy"
    supported = frozenset({Action.BLOCK_IP, Action.ISOLATE_HOST, Action.VIRTUAL_PATCH})

    def __init__(self, containment_file: Path, resolve_host=None):
        self.path = containment_file
        self.resolve_host = resolve_host or (lambda h: None)

    def read(self) -> dict:
        if not self.path.is_file():
            return {"revision": 0, "updated_at": None, "rules": []}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _write(self, doc: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".containment.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.path)

    def execute(self, intent: ContainmentIntent, *, dry_run: bool = False) -> DriverResult:
        if intent.action not in self.supported:
            return DriverResult(self.name, intent.action.value, "failed", "action not supported by lab proxy")
        value = intent.value
        if intent.kind is TargetKind.HOST:
            ip = self.resolve_host(value)
            if not ip:
                return DriverResult(self.name, intent.action.value, "failed", f"cannot resolve host {value} to an IP")
            value = ip
        rule_id = short_rule_id(intent.incident_id, intent.action.value, value, ",".join(intent.tags))
        rule = {"rule_id": rule_id, "action": intent.action.value, "value": value,
                "incident_id": intent.incident_id, "created_at": fmt_utc(now_utc())}
        if intent.action is Action.VIRTUAL_PATCH:
            rule["mode"] = "exact" if "exact" in intent.tags else "payload"
        if dry_run:
            return DriverResult(self.name, intent.action.value, "simulated", "dry run: rule not written", rule, rule_id)
        doc = self.read()
        if any(r["rule_id"] == rule_id for r in doc["rules"]):
            return DriverResult(self.name, intent.action.value, "executed", "rule already active (idempotent)", rule, rule_id)
        doc["rules"].append(rule)
        doc["revision"] = int(doc.get("revision", 0)) + 1
        doc["updated_at"] = rule["created_at"]
        self._write(doc)
        return DriverResult(self.name, intent.action.value, "executed",
                            f"containment.json revision {doc['revision']}", rule, rule_id)

    def rollback(self, result: DriverResult, *, dry_run: bool = False) -> DriverResult:
        if dry_run or not result.rule_id:
            return DriverResult(self.name, result.action, "simulated", "dry run rollback", None, result.rule_id)
        doc = self.read()
        before = len(doc["rules"])
        doc["rules"] = [r for r in doc["rules"] if r["rule_id"] != result.rule_id]
        if len(doc["rules"]) != before:
            doc["revision"] = int(doc.get("revision", 0)) + 1
            doc["updated_at"] = fmt_utc(now_utc())
            self._write(doc)
        return DriverResult(self.name, result.action, "rolled_back", f"rule {result.rule_id} removed", None, result.rule_id)
