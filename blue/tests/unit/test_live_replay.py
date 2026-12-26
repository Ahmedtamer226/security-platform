"""M07-04: BLUE_LIVE_REPLAY selects the real Red replay engine, through the pinned
lab transport, instead of the lab-twin prediction -- and never without opting in.

A genuine replay against the authorized lab target (red/lab's vulnapp, isolated,
disposable) was run manually for this change and is recorded in
docs/isolated-stack-verification-2026-12-25.md: a real injection step scored
``vulnerable``, the same PoC against the benign endpoint scored ``patched``, and an
out-of-scope host was refused by the scope guard before any socket opened. These
tests cover the wiring and the safety defaults with network isolated (MockTransport),
which is what CI should run.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blue_team.config import ConfigError, load_settings
from blue_team.integration.retest import LabTwinReplayer, RedLibraryReplayer
from blue_team.samples import generate_scenario, write_scenario
from blue_team.service import BlueService


def test_live_replay_needs_integrated_mode():
    with pytest.raises(ConfigError, match="integrated mode"):
        load_settings(env={"MODE": "standalone", "BLUE_LIVE_REPLAY": "true"})


def test_live_replay_is_off_by_default(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    settings = load_settings(env={"MODE": "standalone", "BLUE_STATE_DIR": str(tmp_path / "s"),
                                   "BLUE_LOG_DIR": str(logs)})
    assert settings.live_replay is False
    svc = BlueService(settings, model)
    assert isinstance(svc.replayer, LabTwinReplayer)


def test_live_replay_true_builds_the_red_library_replayer(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    settings = load_settings(env={
        "MODE": "integrated", "GRC_BASE_URL": "http://grc.invalid", "BLUE_SERVICE_TOKEN": "t",
        "BLUE_STATE_DIR": str(tmp_path / "s"), "BLUE_LOG_DIR": str(logs),
        "BLUE_LIVE_REPLAY": "true", "BLUE_SCOPE_CONFIG": str(Path(__file__).resolve().parents[3] / "red" / "config" / "scope.yaml"),
        "FIXTURES_DIR": str(tmp_path / "fixtures-unused"),
    })
    assert settings.live_replay is True
    svc = BlueService(settings, model, grc=_StubGrc())
    assert isinstance(svc.replayer, RedLibraryReplayer)
    assert svc.replayer.live is True


class _StubGrc:
    def assets(self):
        return []
