"""Driver interface shared by every vendor adapter (M07-01)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from blue_team.soar.intents import Action, ContainmentIntent


@dataclass
class DriverResult:
    driver: str
    action: str
    status: str                   # executed | simulated | failed | rolled_back
    detail: str
    command: str | dict | None = None
    rule_id: str | None = None
    extra: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"driver": self.driver, "action": self.action, "status": self.status, "detail": self.detail,
                "command": self.command, "rule_id": self.rule_id}


class Driver(Protocol):
    name: str
    supported: frozenset[Action]

    def execute(self, intent: ContainmentIntent, *, dry_run: bool) -> DriverResult: ...

    def rollback(self, result: DriverResult, *, dry_run: bool) -> DriverResult: ...
