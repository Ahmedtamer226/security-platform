import json
from pathlib import Path

import pytest

from app.config import ConfigError, load_settings
from app.core.exceptions import json_pointer
from app.core.permissions import Perm, Role, has_permission
from app.core.redaction import scrub
from app.core.security import (
    hash_password,
    hash_session_token,
    match_service_token,
    verify_password,
)
from app.schemas.asset import AssetCreate
from tests.conftest import REPO_ROOT, TOKENS


def _settings(**overrides):
    return load_settings({**TOKENS, **overrides})


def test_service_tokens_match_exactly() -> None:
    s = _settings()
    assert match_service_token(s, "a" * 64) == "red"
    assert match_service_token(s, "b" * 64) == "blue"
    assert match_service_token(s, "c" * 64) == "admin"
    assert match_service_token(s, "a" * 63) is None
    assert match_service_token(s, "") is None


def test_config_rejects_weak_or_reused_tokens() -> None:
    with pytest.raises(ConfigError):
        _settings(RED_SERVICE_TOKEN="short")
    with pytest.raises(ConfigError):
        _settings(BLUE_SERVICE_TOKEN="a" * 64)
    with pytest.raises(ConfigError):
        _settings(MODE="demo")
    with pytest.raises(ConfigError):
        _settings(GRC_RISK_METHODOLOGY="cosine_vibes")
    assert _settings(GRC_RISK_METHODOLOGY="nist800_30_inspired_v1").risk_methodology == (
        "nist800_30_inspired_v1"
    )


def test_settings_repr_hides_tokens() -> None:
    assert "a" * 64 not in repr(_settings())


def test_password_hashing() -> None:
    stored = hash_password("correct horse battery")
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong password!!", stored)
    assert not verify_password("x", "garbage")
    with pytest.raises(ValueError):
        hash_password("short")


def test_session_token_hash_is_not_the_token() -> None:
    assert hash_session_token("abc") != "abc" and len(hash_session_token("abc")) == 64


def test_permission_matrix_matches_standard() -> None:
    assert has_permission(Role.RED_SERVICE, Perm.FINDING_CREATE)
    assert not has_permission(Role.RED_SERVICE, Perm.FINDING_READ)
    assert not has_permission(Role.RED_SERVICE, Perm.INCIDENT_CREATE)
    assert has_permission(Role.BLUE_SERVICE, Perm.FINDING_READ)
    assert has_permission(Role.BLUE_SERVICE, Perm.INCIDENT_CREATE)
    assert not has_permission(Role.BLUE_SERVICE, Perm.FINDING_CREATE)
    assert has_permission(Role.ADMIN_SERVICE, Perm.EXERCISE_WRITE)
    # A service token is never a CISO; admin is separated from approvals.
    for role in (Role.RED_SERVICE, Role.BLUE_SERVICE, Role.ADMIN_SERVICE, Role.ADMIN):
        assert not has_permission(role, Perm.APPROVAL_DECIDE)
    assert has_permission(Role.CISO, Perm.APPROVAL_DECIDE)


def test_audit_scrub_removes_secrets() -> None:
    cleaned = scrub(
        {
            "user": "a",
            "password": "x",
            "nested": {"X-Service-Token": "y", "ok": [{"api_key": 1, "n": 2}]},
        }
    )
    assert cleaned == {"user": "a", "nested": {"ok": [{"n": 2}]}}


def test_json_pointer() -> None:
    assert json_pointer(("body", "poc", "steps", 0, "url")) == "/poc/steps/0/url"
    assert json_pointer(("body",)) is None
    assert json_pointer(("query", "a/b")) == "/a~1b"


def test_assets_fixture_is_valid_and_covers_all_tiers() -> None:
    raw = json.loads((REPO_ROOT / "shared/fixtures/grc/assets.json").read_text())
    assets = [AssetCreate.model_validate(a) for a in raw["assets"]]
    assert 10 <= len(assets) <= 20  # includes the lab hosts Blue's telemetry names
    assert {a.criticality_tier for a in assets} == {1, 2, 3, 4}
    ids = {a.asset_id for a in assets}
    assert len(ids) == len(assets)
    assert len({a.hostname for a in assets}) == len(assets)
    for a in assets:
        assert set(a.depends_on) <= ids and a.asset_id not in a.depends_on
    types = {a.asset_type for a in assets}
    assert {
        "web_application",
        "rest_api",
        "llm_chatbot",
        "active_directory",
        "linux_server",
        "database_server",
        "firewall",
        "network_device",
    } <= types


def test_no_real_looking_secrets_in_fixture() -> None:
    text = Path(REPO_ROOT / "shared/fixtures/grc/assets.json").read_text().lower()
    assert "password" not in text and "token" not in text
