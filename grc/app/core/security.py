"""Low-level security helpers: service-token matching, password hashing, session tokens.

Pure standard library, so these can be unit-tested without the web framework.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from app.config import Settings

# scrypt parameters (n=2**14, r=8, p=1): about 16 MB of memory per hash, OWASP-acceptable.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _DKLEN = 2**14, 8, 1, 32
MIN_PASSWORD_LENGTH = 12


def match_service_token(settings: Settings, presented: str) -> str | None:
    """Return 'red' / 'blue' / 'admin' for a valid token, else None.

    Every comparison runs (no early exit) and uses hmac.compare_digest, so the response
    time doesn't reveal which token, or how much of one, matched.
    """
    presented_bytes = presented.encode("utf-8", "replace")
    candidates = {
        "red": settings.red_service_token,
        "blue": settings.blue_service_token,
        "admin": settings.admin_service_token,
    }
    matched: str | None = None
    for name, expected in candidates.items():
        if hmac.compare_digest(presented_bytes, expected.encode()):
            matched = name
    return matched


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, digest_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(digest_hex) // 2,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Only the SHA-256 of a session token is stored, so a DB leak exposes no sessions."""
    return hashlib.sha256(token.encode()).hexdigest()


# A dummy hash used when a username doesn't exist, so the login takes the same time
# whether or not the user exists (prevents username enumeration by timing).
# Not a credential: a well-formed hash that no password matches.
DUMMY_PASSWORD_HASH = "scrypt$16384$8$1$" + "0" * 32 + "$" + "0" * 64
