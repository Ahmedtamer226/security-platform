"""Shared fixtures.

Unit tests must not touch the network (Standards §10): a socket kill-switch blocks any
outbound connection. API tests need FastAPI + SQLAlchemy and are skipped when those
aren't installed, so the pure-logic tests still run anywhere.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

GRC_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = GRC_DIR.parent
sys.path.insert(0, str(GRC_DIR))

TOKENS = {
    "RED_SERVICE_TOKEN": "a" * 64,
    "BLUE_SERVICE_TOKEN": "b" * 64,
    "ADMIN_SERVICE_TOKEN": "c" * 64,
}
ADMIN_PASSWORD = "synthetic-admin-pass-123"


_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block outbound network in tests, but allow loopback.

    Loopback must stay open: on Windows, asyncio's event loop creates its internal
    self-pipe with a TCP connection to 127.0.0.1 (socket.socketpair fallback).
    """

    def guard(self, address, *args, **kwargs):  # noqa: ANN001
        if self.family == getattr(socket, "AF_UNIX", None):
            return original(self, address, *args, **kwargs)
        host = address[0] if isinstance(address, tuple) and address else address
        if host in _LOOPBACK_HOSTS:
            return original(self, address, *args, **kwargs)
        raise RuntimeError(f"Network access blocked in unit tests: {address}")

    original = socket.socket.connect
    monkeypatch.setattr(socket.socket, "connect", guard)


def make_env(tmp_path: Path, mode: str = "standalone") -> dict[str, str]:
    return {
        **TOKENS,
        "MODE": mode,
        "GRC_DATABASE_URL": f"sqlite:///{tmp_path / 'grc.db'}",
        "FIXTURES_DIR": str(REPO_ROOT / "shared" / "fixtures"),
        "GRC_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASSWORD,
        "LOG_LEVEL": "WARNING",
        # Offline RAG doubles: no Ollama or Chroma in unit tests (real ones run in Docker).
        "GRC_UPLOADS_DIR": str(tmp_path / "uploads"),
        "GRC_CHROMA_DIR": str(tmp_path / "chroma"),
        "GRC_EMBEDDER": "hashing",
        "GRC_VECTOR_STORE": "memory",
        "GRC_LLM_BACKEND": "disabled",
        "GRC_RAG_MIN_SCORE": "0.05",
        "GRC_SEED_BASELINES": "false",  # tests that need them turn this on
    }


@pytest.fixture
def app_factory(tmp_path: Path):
    """Build an app (and TestClient) with optional env overrides; closes them at the end."""
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from app.config import load_settings
    from app.main import create_app

    clients = []

    def build(**env_overrides: str):
        env = {**make_env(tmp_path / f"app{len(clients)}"), **env_overrides}
        client = TestClient(create_app(load_settings(env)))
        client.__enter__()
        clients.append(client)
        return client

    yield build
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def app_client(app_factory):
    return app_factory()


def svc(name: str) -> dict[str, str]:
    return {"X-Service-Token": TOKENS[f"{name.upper()}_SERVICE_TOKEN"]}


RED, BLUE, ADMIN = svc("red"), svc("blue"), svc("admin")
