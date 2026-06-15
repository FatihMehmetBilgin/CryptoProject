"""Runtime configuration, sourced from environment variables.

Keeping config out of code is a prerequisite for real deployments: the same
image runs against SQLite locally and PostgreSQL in production, driven purely by
``DATABASE_URL`` and friends.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    return int(raw) if raw else default


@dataclass(frozen=True)
class Settings:
    # Data layer. e.g. postgresql+psycopg://user:pass@host:5432/securemail
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///securemail_web.db")

    # Session tokens
    token_ttl_seconds: int = _int("TOKEN_TTL_SECONDS", 60 * 60)

    # Server-side hardening applied on top of the client-derived auth_key
    server_pbkdf2_iters: int = _int("SERVER_PBKDF2_ITERS", 100_000)

    # CORS: comma-separated list of allowed origins ("" => same-origin only)
    cors_origins: str = os.getenv("CORS_ORIGINS", "")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
