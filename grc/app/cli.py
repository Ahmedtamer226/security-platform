"""Small admin CLI.

python -m app.cli create-user <username> <role> "<Display Name>"   (prompts for password)
python -m app.cli gen-tokens                                       (prints .env lines)
"""

from __future__ import annotations

import getpass
import secrets
import sys

from app.config import load_settings
from app.database.init_db import create_schema
from app.database.session import build_engine, build_session_factory
from app.schemas.auth import UserCreate
from app.services import user_service


def _create_user(args: list[str]) -> int:
    if len(args) != 3:
        print(__doc__)
        return 2
    username, role, display_name = args
    password = getpass.getpass("Password (min 12 chars): ")
    settings = load_settings()
    engine = build_engine(settings.database_url)
    create_schema(engine)
    with build_session_factory(engine)() as db:
        user = user_service.create_user(
            db,
            None,
            UserCreate(username=username, role=role, display_name=display_name, password=password),
        )
    print(f"created {user.username} ({user.role})")
    return 0


def _gen_tokens() -> int:
    for name in ("RED_SERVICE_TOKEN", "BLUE_SERVICE_TOKEN", "ADMIN_SERVICE_TOKEN"):
        print(f"{name}={secrets.token_hex(32)}")
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["create-user"]:
        return _create_user(argv[1:])
    if argv[:1] == ["gen-tokens"]:
        return _gen_tokens()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
