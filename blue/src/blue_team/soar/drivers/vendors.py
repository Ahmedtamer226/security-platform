"""Vendor drivers that translate the same intents into real product commands (OQ-03).

=====================  ==============================================  ==========
Driver                 What it produces                                Lab mode
=====================  ==============================================  ==========
``iptables``           ``iptables -I FORWARD ... -j DROP`` commands      dry run*
``fortigate``          FortiOS REST call ``/api/v2/monitor/user/        dry run /
                       banned/add_users`` (quarantine an IP)            mock sender
``active_directory``   PowerShell ``Disable-ADAccount -Identity ...``     dry run
=====================  ==============================================  ==========

\\* The lab has no real FortiGate or AD (A-02: synthetic lab), so these drivers build the
exact command or API request and return it as ``simulated``. Turning one live is a config
change (remove it from ``dry_run_drivers``) plus a sender/executor, not a code change in
the playbooks. All values were validated by :class:`ContainmentIntent`, and commands are
built as argument lists, never through a shell string.
"""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable

from blue_team.engine_ids import short_rule_id
from blue_team.soar.drivers.base import DriverResult
from blue_team.soar.intents import Action, ContainmentIntent, TargetKind


class IptablesDriver:
    name = "iptables"
    supported = frozenset({Action.BLOCK_IP, Action.ISOLATE_HOST})

    def __init__(self, resolve_host=None, runner: Callable[[list[str]], int] | None = None):
        self.resolve_host = resolve_host or (lambda h: None)
        self.runner = runner or (lambda argv: subprocess.run(argv, check=False).returncode)  # noqa: S603

    def _argv(self, intent: ContainmentIntent) -> list[list[str]] | None:
        ip = intent.value if intent.kind is TargetKind.IP else self.resolve_host(intent.value)
        if not ip:
            return None
        tag = ["-m", "comment", "--comment", f"blue:{intent.incident_id[:8]}"]
        if intent.action is Action.BLOCK_IP:
            return [["iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP", *tag]]
        return [["iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP", *tag],
                ["iptables", "-I", "FORWARD", "-d", ip, "-j", "DROP", *tag]]

    def execute(self, intent: ContainmentIntent, *, dry_run: bool = True) -> DriverResult:
        cmds = self._argv(intent)
        if cmds is None:
            return DriverResult(self.name, intent.action.value, "failed", f"cannot resolve {intent.value}")
        text = " && ".join(shlex.join(c) for c in cmds)
        rid = short_rule_id(intent.incident_id, self.name, text)
        if dry_run:
            return DriverResult(self.name, intent.action.value, "simulated", "dry run", text, rid)
        for argv in cmds:
            if self.runner(argv) != 0:
                return DriverResult(self.name, intent.action.value, "failed", f"command failed: {shlex.join(argv)}", text, rid)
        return DriverResult(self.name, intent.action.value, "executed", "iptables rules inserted", text, rid)

    def rollback(self, result: DriverResult, *, dry_run: bool = True) -> DriverResult:
        undo = str(result.command or "").replace(" -I ", " -D ")
        if dry_run:
            return DriverResult(self.name, result.action, "simulated", "dry run rollback", undo, result.rule_id)
        for part in undo.split(" && "):
            self.runner(shlex.split(part))
        return DriverResult(self.name, result.action, "rolled_back", "iptables rules deleted", undo, result.rule_id)


class FortiGateDriver:
    """FortiOS REST: quarantine (ban) an IP for a limited time."""

    name = "fortigate"
    supported = frozenset({Action.BLOCK_IP, Action.ISOLATE_HOST})

    def __init__(self, base_url: str = "https://fw-edge.corp.lab", vdom: str = "root",
                 sender: Callable[[dict], int] | None = None, resolve_host=None, expiry_sec: int = 3600):
        self.base_url = base_url.rstrip("/")
        self.vdom = vdom
        self.sender = sender
        self.resolve_host = resolve_host or (lambda h: None)
        self.expiry = expiry_sec

    def request_for(self, intent: ContainmentIntent) -> dict | None:
        ip = intent.value if intent.kind is TargetKind.IP else self.resolve_host(intent.value)
        if not ip:
            return None
        return {"method": "POST", "url": f"{self.base_url}/api/v2/monitor/user/banned/add_users?vdom={self.vdom}",
                "headers": {"Authorization": "Bearer <FORTIGATE_API_TOKEN>", "Content-Type": "application/json"},
                "json": {"ip_addresses": [ip], "expiry": self.expiry}}

    def execute(self, intent: ContainmentIntent, *, dry_run: bool = True) -> DriverResult:
        req = self.request_for(intent)
        if req is None:
            return DriverResult(self.name, intent.action.value, "failed", f"cannot resolve {intent.value}")
        rid = short_rule_id(intent.incident_id, self.name, req["json"]["ip_addresses"][0])
        if dry_run or self.sender is None:
            return DriverResult(self.name, intent.action.value, "simulated", "dry run (no FortiGate in lab)", req, rid)
        status = self.sender(req)
        ok = 200 <= status < 300
        return DriverResult(self.name, intent.action.value, "executed" if ok else "failed", f"HTTP {status}", req, rid)

    def rollback(self, result: DriverResult, *, dry_run: bool = True) -> DriverResult:
        req = dict(result.command or {})
        if req:
            req = {**req, "url": req["url"].replace("add_users", "clear_users")}
        if dry_run or self.sender is None:
            return DriverResult(self.name, result.action, "simulated", "dry run rollback", req, result.rule_id)
        status = self.sender(req)
        return DriverResult(self.name, result.action, "rolled_back" if 200 <= status < 300 else "failed",
                            f"HTTP {status}", req, result.rule_id)


class ActiveDirectoryDriver:
    name = "active_directory"
    supported = frozenset({Action.DISABLE_USER})

    def __init__(self, runner: Callable[[list[str]], int] | None = None):
        self.runner = runner

    @staticmethod
    def argv(sam: str, enable: bool = False) -> list[str]:
        verb = "Enable-ADAccount" if enable else "Disable-ADAccount"
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", verb, "-Identity", sam]

    def execute(self, intent: ContainmentIntent, *, dry_run: bool = True) -> DriverResult:
        argv = self.argv(intent.value)
        rid = short_rule_id(intent.incident_id, self.name, intent.value)
        if dry_run or self.runner is None:
            return DriverResult(self.name, intent.action.value, "simulated", "dry run (no AD in lab)", shlex.join(argv), rid)
        rc = self.runner(argv)
        return DriverResult(self.name, intent.action.value, "executed" if rc == 0 else "failed", f"exit {rc}",
                            shlex.join(argv), rid)

    def rollback(self, result: DriverResult, *, dry_run: bool = True) -> DriverResult:
        sam = str(result.command or "").split()[-1] if result.command else ""
        argv = self.argv(sam, enable=True)
        if dry_run or self.runner is None:
            return DriverResult(self.name, result.action, "simulated", "dry run rollback", shlex.join(argv), result.rule_id)
        rc = self.runner(argv)
        return DriverResult(self.name, result.action, "rolled_back" if rc == 0 else "failed", f"exit {rc}",
                            shlex.join(argv), result.rule_id)


class _CommandDriver:
    """Shared dry-run/execute/rollback flow for drivers that are a list of argv commands.

    Without a ``runner`` (no device in the lab) every result is ``simulated``.
    """

    name = ""
    supported = frozenset({Action.BLOCK_IP, Action.ISOLATE_HOST})

    def __init__(self, resolve_host=None, runner: Callable[[list[str]], int] | None = None):
        self.resolve_host = resolve_host or (lambda h: None)
        self.runner = runner

    def commands(self, action: Action, ip: str, tag: str) -> tuple[list[list[str]], list[list[str]]]:
        raise NotImplementedError

    def execute(self, intent: ContainmentIntent, *, dry_run: bool = True) -> DriverResult:
        ip = intent.value if intent.kind is TargetKind.IP else self.resolve_host(intent.value)
        if not ip:
            return DriverResult(self.name, intent.action.value, "failed", f"cannot resolve {intent.value}")
        do, undo = self.commands(intent.action, ip, f"blue-{intent.incident_id[:8]}")
        text = " && ".join(shlex.join(c) for c in do)
        rid = short_rule_id(intent.incident_id, self.name, text)
        extra = {"undo": undo}
        if dry_run or self.runner is None:
            return DriverResult(self.name, intent.action.value, "simulated", "dry run (no device in lab)",
                                text, rid, extra)
        rc = next((code for argv in do if (code := self.runner(argv)) != 0), 0)
        return DriverResult(self.name, intent.action.value, "executed" if rc == 0 else "failed", f"exit {rc}",
                            text, rid, extra)

    def rollback(self, result: DriverResult, *, dry_run: bool = True) -> DriverResult:
        undo = result.extra.get("undo") or []
        text = " && ".join(shlex.join(c) for c in undo)
        if dry_run or self.runner is None:
            return DriverResult(self.name, result.action, "simulated", "dry run rollback", text, result.rule_id)
        rc = next((code for argv in undo if (code := self.runner(argv)) != 0), 0)
        return DriverResult(self.name, result.action, "rolled_back" if rc == 0 else "failed", f"exit {rc}",
                            text, result.rule_id)


class CiscoAsaDriver(_CommandDriver):
    """Cisco ASA ``shun``: drops all traffic from the address."""

    name = "cisco_asa"

    def commands(self, action, ip, tag):
        return [["shun", ip]], [["no", "shun", ip]]


class WindowsFirewallDriver(_CommandDriver):
    name = "windows_firewall"

    def commands(self, action, ip, tag):
        directions = ["in"] if action is Action.BLOCK_IP else ["in", "out"]
        base = ["netsh", "advfirewall", "firewall"]
        return ([[*base, "add", "rule", f"name={tag}-{d}", f"dir={d}", "action=block", f"remoteip={ip}"]
                 for d in directions],
                [[*base, "delete", "rule", f"name={tag}-{d}"] for d in directions])
