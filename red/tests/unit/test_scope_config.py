"""Allowlist config loading and the hard-coded safety floor."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from red_team.scope import ScopeConfig, ScopeConfigError, is_hard_denied, load_scope_config
from tests.conftest import SCOPE_CONFIG_PATH


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "scope.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_shipped_config_loads() -> None:
    cfg = load_scope_config(SCOPE_CONFIG_PATH)
    assert "localhost" in cfg.allowed_hosts
    assert ipaddress.ip_network("127.0.0.1/32") in cfg.allowed_networks
    assert ipaddress.ip_network("172.20.0.0/16") in cfg.allowed_networks
    assert cfg.admit_unlisted_hosts_in_allowed_networks is False


def test_config_is_immutable() -> None:
    cfg = load_scope_config(SCOPE_CONFIG_PATH)
    with pytest.raises(Exception):  # noqa: B017 - pydantic frozen instance error
        cfg.admit_unlisted_hosts_in_allowed_networks = True  # type: ignore[misc]


@pytest.mark.parametrize(
    "network",
    [
        "8.8.8.0/24",  # public
        "0.0.0.0/0",  # everything
        "::/0",
        "169.254.0.0/16",  # metadata / link-local (is_private=True in Python!)
        "169.254.169.254/32",
        "100.64.0.0/10",  # CGNAT
        "224.0.0.0/4",  # multicast
        "fe80::/64",
        "10.0.0.0/7",  # spills over into public 11.0.0.0/8
    ],
)
def test_unsafe_networks_rejected_at_load(tmp_path: Path, network: str) -> None:
    p = write(tmp_path, f"version: 1\nallowed_networks: ['{network}']\n")
    with pytest.raises(ScopeConfigError):
        load_scope_config(p)


@pytest.mark.parametrize(
    "hosts",
    ["['*.lab']", "['juice-shop.lab:3000']", "['http://juice-shop.lab']", "['127.0.0.1']", "['']"],
)
def test_bad_host_entries_rejected(tmp_path: Path, hosts: str) -> None:
    p = write(tmp_path, f"version: 1\nallowed_hosts: {hosts}\n")
    with pytest.raises(ScopeConfigError):
        load_scope_config(p)


def test_host_entries_normalized() -> None:
    cfg = ScopeConfig(allowed_hosts=["Juice-Shop.LAB."])
    assert cfg.allowed_hosts == frozenset({"juice-shop.lab"})


@pytest.mark.parametrize(
    "text",
    [
        "allowed_schemes: [http, ftp]\n",
        "allowed_schemes: []\n",
        "unknown_key: 1\n",  # extra="forbid": typos fail loudly
        "version: 2\n",
        "allowed_networks: ['172.20.0.1/16']\n",  # host bits set -> strict parse fails
        "- just\n- a list\n",
        "allowed_networks: [\n",  # invalid YAML
    ],
)
def test_invalid_config_documents(tmp_path: Path, text: str) -> None:
    with pytest.raises(ScopeConfigError):
        load_scope_config(write(tmp_path, text))


def test_missing_config_file(tmp_path: Path) -> None:
    with pytest.raises(ScopeConfigError):
        load_scope_config(tmp_path / "does-not-exist.yaml")


def test_empty_config_allows_nothing() -> None:
    cfg = ScopeConfig()
    assert cfg.allowed_hosts == frozenset() and cfg.allowed_networks == ()


@pytest.mark.parametrize(
    ("ip", "denied"),
    [
        ("8.8.8.8", True),
        ("1.1.1.1", True),
        ("169.254.169.254", True),
        ("::ffff:8.8.8.8", True),
        ("2001:4860:4860::8888", True),
        ("0.0.0.0", True),
        ("127.0.0.1", False),
        ("172.20.0.10", False),
        ("10.1.2.3", False),
        ("::1", False),
    ],
)
def test_hard_floor(ip: str, denied: bool) -> None:
    assert is_hard_denied(ipaddress.ip_address(ip)) is denied
