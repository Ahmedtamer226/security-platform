"""The run's in-memory secret store (ADR-004 D7 check 1). Red-internal.

Kept apart from :mod:`red_team.reporting.export_guard` so that code which only
records secrets (the replay library) does not depend on the Finding model.
:mod:`~red_team.reporting.export_guard` re-exports both names.
"""

from __future__ import annotations

from collections.abc import Iterable

#: D7 check 1: shorter captured values are skipped (too likely to occur by chance).
MIN_SECRET_LENGTH = 8


class SecretStore:
    """D7 check 1: secrets Red received during one run, kept in memory only [PLAN p.15].

    Holds **response-derived secrets only** (ADR-004 D7, "Secret store contents"):
    session tokens, JWTs, cookies, CSRF tokens, API keys and similar values Red
    received from the target. Red's own synthetic lab login credentials, sent in
    requests, are never added, even if a response echoes them: a chained PoC carries
    them in its login-step body by approved design [STD s.6.2], and check 1 would
    otherwise reject every such finding. The store cannot see where a value came
    from, so the code that fills it applies this rule.

    The store never prints its values: ``repr`` shows only how many it holds.
    """

    __slots__ = ("_values",)

    def __init__(self, values: Iterable[str] = ()) -> None:
        self._values: set[str] = set()
        for value in values:
            self.add(value)

    def add(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("secret values are strings")
        if len(value) >= MIN_SECRET_LENGTH:
            self._values.add(value)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"SecretStore(<{len(self._values)} values>)"

    def found_in(self, text: str) -> bool:
        return any(value in text for value in self._values)
