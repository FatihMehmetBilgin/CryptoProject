from __future__ import annotations

import datetime
import hashlib
import hmac
import os
from dataclasses import dataclass

from backend.crypto import generate_rsa_keypair
from backend.keystore import KeyStore
from database.db import Database


PBKDF2_ITERATIONS_DEFAULT = 200_000
SALT_LEN = 16

# ---- Lockout Policy ----
MAX_ATTEMPTS_BEFORE_LOCK = 5
LOCK_MINUTES = 5


def pbkdf2_hash(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )


def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def utc_now() -> str:
    return _now_utc().replace(tzinfo=None).isoformat(timespec="seconds") + "Z"


def _parse_utc(ts: str) -> datetime.datetime:
    # ts like "2025-12-24T10:00:00Z"
    if ts.endswith("Z"):
        ts = ts[:-1]
    return datetime.datetime.fromisoformat(ts)


def _utc_plus_minutes(minutes: int) -> str:
    dt = _now_utc().replace(tzinfo=None) + datetime.timedelta(minutes=minutes)
    return dt.isoformat(timespec="seconds") + "Z"


@dataclass(frozen=True)
class AuthSession:
    username: str
    private_key_pem_encrypted: bytes
    password_bytes: bytes


def register_user(db: Database, keystore: KeyStore, username: str, password: str) -> None:
    db.init_schema()

    if db.user_exists(username):
        raise ValueError("Username already exists.")

    salt = os.urandom(SALT_LEN)
    iterations = PBKDF2_ITERATIONS_DEFAULT
    pwd_hash = pbkdf2_hash(password, salt, iterations)

    created_at = utc_now()

    kp = generate_rsa_keypair(password=password.encode("utf-8"))

    # Save private key to DB as well (for Rubric requirement)
    db.insert_user(
        username=username,
        salt=salt,
        iterations=iterations,
        pwd_hash=pwd_hash,
        public_key_pem=kp.public_pem,
        private_key_pem_encrypted=kp.private_pem_encrypted,
        created_at=created_at,
    )

    # Keep the filesystem fallback if desired
    keystore.save_private_key_pem(username, kp.private_pem_encrypted)


def login_user(db: Database, keystore: KeyStore, username: str, password: str) -> AuthSession:
    db.init_schema()

    user = db.get_user(username)
    if not user:
        raise ValueError("User not found.")

    # Lock check
    if user.locked_until:
        try:
            locked_until_dt = _parse_utc(user.locked_until)
        except Exception:
            # Malformed lock field -> ignore it rather than locking out forever.
            locked_until_dt = None
        if locked_until_dt is not None and _now_utc().replace(tzinfo=None) < locked_until_dt:
            raise ValueError(f"Account is temporarily locked until {user.locked_until}.")

    computed = pbkdf2_hash(password, user.salt, user.iterations)
    if not hmac.compare_digest(computed, user.pwd_hash):
        # Failed attempt update
        attempts = (user.failed_attempts or 0) + 1
        locked_until = None
        if attempts >= MAX_ATTEMPTS_BEFORE_LOCK:
            locked_until = _utc_plus_minutes(LOCK_MINUTES)

        db.set_login_state(
            username=username,
            failed_attempts=attempts,
            last_failed_at=utc_now(),
            locked_until=locked_until,
        )
        if locked_until:
            raise ValueError(f"Login failed. Account locked until {locked_until}.")
        raise ValueError("Login failed (wrong password).")

    # Success -> reset attempts
    db.reset_login_state(username)

    # Private key: prefer DB, fallback to keystore
    priv_pem_enc = user.private_key_pem_encrypted
    if not priv_pem_enc:
        priv_pem_enc = db.get_private_key_encrypted(username)
    if not priv_pem_enc:
        priv_pem_enc = keystore.load_private_key_pem(username)
        # Optional: write back to DB
        db.update_private_key_encrypted(username, priv_pem_enc)

    return AuthSession(
        username=username,
        private_key_pem_encrypted=priv_pem_enc,
        password_bytes=password.encode("utf-8"),
    )