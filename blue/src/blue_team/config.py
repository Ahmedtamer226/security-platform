"""Settings: ``config/blue.yaml`` + environment variables (STD s.8).

Environment variables (names agreed in ``.env.example``):

* ``MODE`` - ``standalone`` (fixtures) or ``integrated`` (live GRC). Required, no default.
* ``GRC_BASE_URL``, ``BLUE_SERVICE_TOKEN`` - integrated mode only.
* ``OLLAMA_BASE_URL``, ``OLLAMA_CHAT_MODEL`` - local LLM for the triage brief.
* ``FIXTURES_DIR``, ``EXERCISE_RUN_ID`` - standalone mode.
* ``BLUE_LOG_DIR`` - where the lab logs are read from (``lab-logs`` volume).
* ``BLUE_CONTAINMENT_FILE`` - ``containment.json`` read by the lab proxy.
* ``BLUE_STATE_DIR`` - Blue's own state (alerts, incidents, outbox, model).
* ``BLUE_LLM_USAGE_FILE`` - one JSON line per LLM call (FinOps), on the ``llm-usage`` volume.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BLUE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = BLUE_ROOT / "config" / "blue.yaml"
FIXTURE_EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"


class ConfigError(ValueError):
    pass


@dataclass
class Settings:
    mode: str
    raw: dict
    grc_base_url: str | None = None
    service_token: str | None = field(default=None, repr=False)
    ollama_base_url: str | None = None
    ollama_model: str = "qwen2.5:3b-instruct-q4_K_M"
    fixtures_dir: Path = BLUE_ROOT / "fixtures"
    exercise_run_id: str = FIXTURE_EXERCISE_RUN_ID
    log_dir: Path = BLUE_ROOT / "samples"
    containment_file: Path = BLUE_ROOT / "state" / "containment.json"
    state_dir: Path = BLUE_ROOT / "state"
    #: FinOps usage log on the shared ``llm-usage`` volume (STD s.8-9); GRC reads all files.
    llm_usage_file: Path | None = None
    #: M07-04, separately approved: replay Red's PoC library through the pinned lab
    #: transport instead of the lab-twin prediction. Off unless BLUE_LIVE_REPLAY=true.
    live_replay: bool = False
    scope_config_path: Path | None = None

    @property
    def detection(self) -> dict:
        return self.raw["detection"]

    @property
    def soar(self) -> dict:
        return self.raw["soar"]

    @property
    def integration(self) -> dict:
        return self.raw["integration"]


def load_settings(config_path: Path | None = None, env: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ if env is None else env)
    raw = yaml.safe_load((config_path or DEFAULT_CONFIG).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise ConfigError("blue.yaml must be a mapping with version: 1")
    mode = env.get("MODE", "")
    if mode not in ("standalone", "integrated"):
        raise ConfigError("MODE must be exactly 'standalone' or 'integrated' (A-04)")
    s = Settings(mode=mode, raw=raw)
    if mode == "integrated":
        s.grc_base_url = env.get("GRC_BASE_URL") or None
        s.service_token = env.get("BLUE_SERVICE_TOKEN") or None
        if not s.grc_base_url or not s.service_token:
            raise ConfigError("integrated mode needs GRC_BASE_URL and BLUE_SERVICE_TOKEN")
    else:
        s.exercise_run_id = env.get("EXERCISE_RUN_ID", FIXTURE_EXERCISE_RUN_ID)
        if s.exercise_run_id != FIXTURE_EXERCISE_RUN_ID:
            raise ConfigError("standalone mode must use the fixture exercise ID (STD s.3)")
    s.ollama_base_url = env.get("OLLAMA_BASE_URL") or None
    s.ollama_model = env.get("OLLAMA_CHAT_MODEL", s.ollama_model)
    if env.get("FIXTURES_DIR"):
        s.fixtures_dir = Path(env["FIXTURES_DIR"])
    if env.get("BLUE_LOG_DIR"):
        s.log_dir = Path(env["BLUE_LOG_DIR"])
    elif mode == "integrated":
        s.log_dir = Path("/var/log/lab")  # the live lab volume, never the bundled samples
    if env.get("BLUE_STATE_DIR"):
        s.state_dir = Path(env["BLUE_STATE_DIR"])
    s.containment_file = Path(env.get("BLUE_CONTAINMENT_FILE", s.state_dir / "containment.json"))
    if env.get("BLUE_LLM_USAGE_FILE"):
        s.llm_usage_file = Path(env["BLUE_LLM_USAGE_FILE"])
    s.live_replay = env.get("BLUE_LIVE_REPLAY", "").strip().lower() in ("1", "true", "yes")
    if s.live_replay and mode != "integrated":
        raise ConfigError("BLUE_LIVE_REPLAY needs integrated mode (it posts retest evidence to GRC)")
    if env.get("BLUE_SCOPE_CONFIG"):
        s.scope_config_path = Path(env["BLUE_SCOPE_CONFIG"])
    elif s.live_replay:
        raise ConfigError("BLUE_LIVE_REPLAY needs BLUE_SCOPE_CONFIG (the approved lab allowlist)")
    return s
