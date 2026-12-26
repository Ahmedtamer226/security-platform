"""Runtime configuration, read from environment variables only (never from the repo).

Secrets (service tokens, bootstrap admin password) come from the git-ignored `.env`.
The app refuses to start if a service token is missing or is not 64 hex characters,
so a misconfigured deployment fails loudly instead of running unauthenticated.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"
STANDALONE_EXERCISE_ID = "66f67171-8704-4437-9b92-de4f9b4715af"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    mode: str
    database_url: str
    red_service_token: str = field(repr=False)
    blue_service_token: str = field(repr=False)
    admin_service_token: str = field(repr=False)
    fixtures_dir: Path
    exercise_run_id: str
    log_level: str = "INFO"
    auto_create_schema: bool = True
    seed_fixtures: bool = True
    seed_baselines: bool = False  # M08-01; load_settings() turns it on
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str | None = field(default=None, repr=False)
    session_ttl_minutes: int = 480
    cors_origins: tuple[str, ...] = ("http://127.0.0.1:5173", "http://localhost:5173")
    max_body_bytes: int = 2_000_000
    risk_methodology: str = "iso27005_inspired_v1"
    uploads_dir: Path = Path("./uploads")
    chroma_dir: Path = Path("./data/chroma")
    embedder: str = "ollama"  # ollama | hashing (offline/test only)
    vector_store: str = "chroma"  # chroma | memory (tests only)
    llm_backend: str = "ollama"  # ollama | disabled (template fallback only)
    max_upload_bytes: int = 25_000_000
    rag_top_k: int = 6
    rag_min_score: float = 0.30
    ollama_base_url: str = "http://ollama:11434"
    ollama_chat_model: str = "qwen2.5:3b-instruct-q4_K_M"
    ollama_embed_model: str = "nomic-embed-text:v1.5"
    # HMAC key that signs CISO decisions (approval evidence). Optional: if unset, a key is
    # derived from ADMIN_SERVICE_TOKEN so signatures still verify; set it in production.
    approval_signing_key: str = field(default="", repr=False)
    version: str = VERSION

    def __post_init__(self) -> None:
        if self.mode not in ("standalone", "integrated"):
            raise ConfigError("MODE must be 'standalone' or 'integrated'")
        tokens = {
            "RED_SERVICE_TOKEN": self.red_service_token,
            "BLUE_SERVICE_TOKEN": self.blue_service_token,
            "ADMIN_SERVICE_TOKEN": self.admin_service_token,
        }
        for name, value in tokens.items():
            if not _HEX64.match(value or ""):
                raise ConfigError(
                    f"{name} must be 64 lowercase hex chars "
                    "(python -c 'import secrets; print(secrets.token_hex(32))')"
                )
        if len(set(tokens.values())) != 3:
            raise ConfigError("The three service tokens must be different")
        from app.modules.risk_engine.methodologies import REGISTRY

        choices = {
            "GRC_EMBEDDER": (self.embedder, {"ollama", "hashing"}),
            "GRC_VECTOR_STORE": (self.vector_store, {"chroma", "memory"}),
            "GRC_LLM_BACKEND": (self.llm_backend, {"ollama", "disabled"}),
        }
        for name, (value, allowed) in choices.items():
            if value not in allowed:
                raise ConfigError(f"{name} must be one of {sorted(allowed)}")
        if not 0.0 <= self.rag_min_score <= 1.0 or not 1 <= self.rag_top_k <= 20:
            raise ConfigError("GRC_RAG_MIN_SCORE must be 0..1 and GRC_RAG_TOP_K 1..20")
        if self.approval_signing_key and (
            not _HEX64.fullmatch(self.approval_signing_key)
            or self.approval_signing_key in tokens.values()
        ):
            raise ConfigError("GRC_APPROVAL_SIGNING_KEY must be 64 hex chars, not a service token")
        if self.risk_methodology not in REGISTRY:
            raise ConfigError(f"GRC_RISK_METHODOLOGY must be one of {sorted(REGISTRY)}")
        if self.bootstrap_admin_password is not None and len(self.bootstrap_admin_password) < 12:
            raise ConfigError("GRC_BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")

    @property
    def signing_key(self) -> bytes:
        if self.approval_signing_key:
            return bytes.fromhex(self.approval_signing_key)
        return hmac.new(
            bytes.fromhex(self.admin_service_token), b"grc-approval-signing-v1", hashlib.sha256
        ).digest()


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def load_settings(env: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ) if env is None else env
    origins = env.get("GRC_CORS_ORIGINS")
    return Settings(
        mode=env.get("MODE", "standalone"),
        database_url=env.get("GRC_DATABASE_URL", "sqlite:///./data/grc.db"),
        red_service_token=env.get("RED_SERVICE_TOKEN", ""),
        blue_service_token=env.get("BLUE_SERVICE_TOKEN", ""),
        admin_service_token=env.get("ADMIN_SERVICE_TOKEN", ""),
        fixtures_dir=Path(env.get("FIXTURES_DIR", "../shared/fixtures")),
        exercise_run_id=env.get("EXERCISE_RUN_ID", STANDALONE_EXERCISE_ID),
        log_level=env.get("LOG_LEVEL", "INFO"),
        auto_create_schema=_bool(env.get("GRC_AUTO_CREATE_SCHEMA"), True),
        seed_fixtures=_bool(env.get("GRC_SEED_FIXTURES"), True),
        seed_baselines=_bool(env.get("GRC_SEED_BASELINES"), True),
        bootstrap_admin_username=env.get("GRC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        bootstrap_admin_password=env.get("GRC_BOOTSTRAP_ADMIN_PASSWORD") or None,
        session_ttl_minutes=int(env.get("GRC_SESSION_TTL_MINUTES", "480")),
        cors_origins=tuple(o.strip() for o in origins.split(","))
        if origins
        else ("http://127.0.0.1:5173", "http://localhost:5173"),
        max_body_bytes=int(env.get("GRC_MAX_BODY_BYTES", "2000000")),
        risk_methodology=env.get("GRC_RISK_METHODOLOGY", "iso27005_inspired_v1"),
        uploads_dir=Path(env.get("GRC_UPLOADS_DIR", "./uploads")),
        chroma_dir=Path(env.get("GRC_CHROMA_DIR", "./data/chroma")),
        embedder=env.get("GRC_EMBEDDER", "ollama"),
        vector_store=env.get("GRC_VECTOR_STORE", "chroma"),
        llm_backend=env.get("GRC_LLM_BACKEND", "ollama"),
        max_upload_bytes=int(env.get("GRC_MAX_UPLOAD_BYTES", "25000000")),
        rag_top_k=int(env.get("GRC_RAG_TOP_K", "6")),
        rag_min_score=float(env.get("GRC_RAG_MIN_SCORE", "0.30")),
        ollama_base_url=env.get("OLLAMA_BASE_URL", "http://ollama:11434"),
        ollama_chat_model=env.get("OLLAMA_CHAT_MODEL", "qwen2.5:3b-instruct-q4_K_M"),
        ollama_embed_model=env.get("OLLAMA_EMBED_MODEL", "nomic-embed-text:v1.5"),
        approval_signing_key=env.get("GRC_APPROVAL_SIGNING_KEY", ""),
    )
