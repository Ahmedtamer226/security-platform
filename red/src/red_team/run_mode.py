"""Run mode and the asset source for M02-01 (SRS A-04; STD s.1 "Modes", s.3, s.8).

``MODE=standalone`` reads the asset list from ``FIXTURES_DIR``; ``MODE=integrated``
calls GRC API-01. The mode is chosen once, from the environment, and never changes
during a run.

Rules:

* **Explicit.** ``MODE`` must be exactly ``standalone`` or ``integrated``. A missing,
  empty or differently spelled value is refused; there is no default.
* **No silent fallback.** In integrated mode a GRC failure (timeout, 5xx after the
  retries, 4xx, invalid response) is raised to the caller. The fixtures are never
  read in integrated mode, so a failing GRC cannot turn a real run into a fixture run.
  Running on fixtures is a restart with ``MODE=standalone``: an operator decision.
* **Isolated.** Standalone mode never builds a GRC client and never reads
  ``GRC_BASE_URL`` or ``RED_SERVICE_TOKEN``. Its exercise ID must be the fixture
  exercise ``66f67171-8704-4437-9b92-de4f9b4715af`` (STD s.3), so every request it
  makes is tagged as fixture traffic for Blue and GRC.
* **Same validation.** The fixture ``grc/assets.json`` goes through the same strict
  API-01 path as a GRC response (:func:`~red_team.recon.targets.decode_asset_profiles`),
  with the same size cap. The file must be a regular file inside ``FIXTURES_DIR``.
* **Fixtures name lab targets only.** In standalone mode, if the scope guard refuses
  any fixture asset's URL (public host, public or metadata IP, unlisted host, bad
  scheme, ...), the whole plan is refused with :class:`StandaloneTargetError`. Bare
  values are skipped as in integrated mode (no URL, nothing to contact).
* **The guard decides in both modes.** Every target, whatever its source, is checked
  by :func:`~red_team.recon.targets.rank_targets`, and every later request still goes
  through the scope-guarded transport.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import httpx

from red_team.grc.client import MAX_RESPONSE_BYTES, GrcClient, GrcSettings
from red_team.recon.targets import (
    AssetProfile,
    AssetProfileError,
    TargetPlan,
    decode_asset_profiles,
    rank_targets,
)
from red_team.scope import ScopeConfig, ScopeGuard, ScopeReason

log = logging.getLogger(__name__)

#: STD s.3: every fixture uses this exercise; standalone services read it from EXERCISE_RUN_ID.
STANDALONE_EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"
#: STD s.11: Hamo's asset fixture, relative to FIXTURES_DIR.
ASSETS_FIXTURE = Path("grc") / "assets.json"
MAX_FIXTURE_BYTES = MAX_RESPONSE_BYTES


class RunMode(StrEnum):
    STANDALONE = "standalone"
    INTEGRATED = "integrated"


class RunModeError(ValueError):
    """The run-mode configuration is missing or inconsistent; nothing is started."""


class FixtureError(Exception):
    """The standalone asset fixture cannot be used."""


class FixtureMissingError(FixtureError):
    pass


class FixtureInvalidError(FixtureError):
    pass


class StandaloneTargetError(Exception):
    """A fixture names a target the scope guard refuses; the standalone plan is refused."""

    def __init__(self, refused: tuple[tuple[str, str], ...]) -> None:
        self.refused = refused  # (asset_id, scope reason code): never URLs
        listed = ", ".join(f"{asset_id} ({reason})" for asset_id, reason in refused)
        super().__init__(
            f"standalone fixtures must name lab targets only; refused by the scope guard: {listed}"
        )


@dataclass(frozen=True, slots=True)
class StandaloneSettings:
    fixtures_dir: Path
    exercise_run_id: str = STANDALONE_EXERCISE_RUN_ID

    def __post_init__(self) -> None:
        if self.exercise_run_id != STANDALONE_EXERCISE_RUN_ID:
            raise RunModeError(
                f"standalone mode runs the fixture exercise only: EXERCISE_RUN_ID must be "
                f"{STANDALONE_EXERCISE_RUN_ID} (STD s.3)"
            )

    @property
    def mode(self) -> RunMode:
        return RunMode.STANDALONE


@dataclass(frozen=True, slots=True)
class IntegratedSettings:
    grc: GrcSettings

    @property
    def mode(self) -> RunMode:
        return RunMode.INTEGRATED


RunSettings = StandaloneSettings | IntegratedSettings


def load_run_settings(env: Mapping[str, str]) -> RunSettings:
    """Read the run mode from the environment (``MODE`` plus that mode's variables only)."""
    raw = env.get("MODE")
    if raw is None or raw == "":
        raise RunModeError("MODE must be set to 'standalone' or 'integrated' (no default)")
    try:
        mode = RunMode(raw)
    except ValueError:
        raise RunModeError("MODE must be exactly 'standalone' or 'integrated'") from None

    if mode is RunMode.INTEGRATED:
        return IntegratedSettings(GrcSettings.from_env(env))  # FIXTURES_DIR is not read

    fixtures_dir = env.get("FIXTURES_DIR", "")
    if not fixtures_dir:
        raise RunModeError("standalone mode needs FIXTURES_DIR")
    run_id = env.get("EXERCISE_RUN_ID", "")
    if not run_id:
        raise RunModeError("standalone mode needs EXERCISE_RUN_ID")
    return StandaloneSettings(Path(fixtures_dir), run_id)  # GRC variables are not read


class FixtureAssetSource:
    """Standalone: ``FIXTURES_DIR/grc/assets.json``, validated exactly like API-01."""

    def __init__(self, settings: StandaloneSettings) -> None:
        if not isinstance(settings, StandaloneSettings):
            raise TypeError("FixtureAssetSource needs StandaloneSettings")
        self._settings = settings

    @property
    def mode(self) -> RunMode:
        return RunMode.STANDALONE

    def load(self) -> list[AssetProfile]:
        root = self._settings.fixtures_dir
        if not root.is_dir():
            raise FixtureMissingError("FIXTURES_DIR is not a directory")
        path = root / ASSETS_FIXTURE
        if not path.exists():
            raise FixtureMissingError(f"missing fixture {ASSETS_FIXTURE.as_posix()}")
        if not path.resolve().is_relative_to(root.resolve()):
            raise FixtureInvalidError(f"{ASSETS_FIXTURE.as_posix()} points outside FIXTURES_DIR")
        if not path.is_file():
            raise FixtureInvalidError(f"{ASSETS_FIXTURE.as_posix()} is not a regular file")
        with path.open("rb") as fh:
            body = fh.read(MAX_FIXTURE_BYTES + 1)
        if len(body) > MAX_FIXTURE_BYTES:
            raise FixtureInvalidError(
                f"{ASSETS_FIXTURE.as_posix()} is larger than {MAX_FIXTURE_BYTES} bytes"
            )
        try:
            return decode_asset_profiles(body)
        except AssetProfileError as exc:
            raise FixtureInvalidError(f"{ASSETS_FIXTURE.as_posix()} {exc}") from None

    def close(self) -> None:
        """Nothing to release (kept so both sources are used the same way)."""


class GrcAssetSource:
    """Integrated: GRC API-01. Every failure is raised; there is no fixture fallback."""

    def __init__(self, client: GrcClient) -> None:
        self._client = client

    @property
    def mode(self) -> RunMode:
        return RunMode.INTEGRATED

    def load(self) -> list[AssetProfile]:
        return self._client.fetch_asset_profiles()

    def close(self) -> None:
        self._client.close()


AssetSource = FixtureAssetSource | GrcAssetSource


def open_asset_source(
    settings: RunSettings,
    *,
    scope: ScopeConfig,
    grc_transport: httpx.BaseTransport | None = None,
    grc_sleep: Callable[[float], None] = time.sleep,
) -> AssetSource:
    """The asset source for the configured mode (the caller closes it)."""
    if isinstance(settings, StandaloneSettings):
        if grc_transport is not None:
            raise RunModeError("standalone mode never talks to GRC; no GRC transport allowed")
        return FixtureAssetSource(settings)
    client = GrcClient(settings.grc, scope=scope, transport=grc_transport, sleep=grc_sleep)
    return GrcAssetSource(client)


def plan_targets(source: AssetSource, guard: ScopeGuard) -> TargetPlan:
    """Load the assets and rank them; the scope guard checks every target in both modes."""
    assets = source.load()
    plan = rank_targets(assets, guard)
    if source.mode is RunMode.STANDALONE:
        refused = tuple(
            (str(s.asset.asset_id), s.reason.value)
            for s in plan.skipped
            if isinstance(s.reason, ScopeReason)
        )
        if refused:
            log.warning("standalone_fixture_refused count=%d", len(refused))
            raise StandaloneTargetError(refused)
    log.info(
        "asset_source mode=%s assets=%d targets=%d skipped=%d",
        source.mode.value,
        len(assets),
        len(plan.targets),
        len(plan.skipped),
    )
    return plan
