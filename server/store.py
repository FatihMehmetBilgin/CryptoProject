"""Storage layer for the E2E web server (SQLAlchemy Core).

The server is a *blind* store: it never sees plaintext messages, raw passwords,
or unwrapped private keys. It only persists:

  * users:    public key, the browser-wrapped private key blob + KDF params,
              and a server-side hash of the client-derived ``auth_key``.
  * messages: opaque ciphertext blobs produced entirely in the browser.

The same code runs on SQLite (dev/tests) and PostgreSQL (production), selected by
``DATABASE_URL``.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List, Optional, Tuple

from sqlalchemy import create_engine, delete, insert, select, update
from sqlalchemy.engine import Engine

from server.config import settings
from server.db import metadata, web_messages, web_users


@dataclass(frozen=True)
class WebUser:
    username: str
    public_key: bytes
    wrapped_priv: bytes
    wrap_iv: bytes
    salt_auth: bytes
    salt_wrap: bytes
    auth_iter: int
    wrap_iter: int


@dataclass(frozen=True)
class WebMessage:
    id: int
    sender: str
    recipient: str
    enc_sym_key: bytes
    enc_sym_key_sender: Optional[bytes]
    nonce: bytes
    ciphertext: bytes
    msg_hash: bytes
    signature: bytes
    created_at: str
    deleted_by_recipient: bool
    deleted_by_sender: bool


def _engine_for(path: Optional[str], url: Optional[str]) -> Engine:
    if url is None:
        url = f"sqlite:///{path}" if path else settings.database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, pool_pre_ping=True, connect_args=connect_args)


class WebStore:
    def __init__(self, path: Optional[str] = None, url: Optional[str] = None) -> None:
        self.engine = _engine_for(path, url)
        self.init_schema()

    def init_schema(self) -> None:
        # Idempotent; Alembic owns migrations in production but create_all keeps
        # dev/test set-up frictionless and never drops or alters existing tables.
        metadata.create_all(self.engine)

    # ---------- auth_key verifier helpers ----------
    @staticmethod
    def _verifier(auth_key: bytes, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", auth_key, salt, settings.server_pbkdf2_iters)

    # ---------- Users ----------
    def user_exists(self, username: str) -> bool:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(web_users.c.username).where(web_users.c.username == username)
            ).first()
            return row is not None

    def create_user(
        self,
        *,
        username: str,
        public_key: bytes,
        wrapped_priv: bytes,
        wrap_iv: bytes,
        salt_auth: bytes,
        salt_wrap: bytes,
        auth_iter: int,
        wrap_iter: int,
        auth_key: bytes,
        created_at: str,
    ) -> None:
        pwd_salt = os.urandom(16)
        pwd_verifier = self._verifier(auth_key, pwd_salt)
        with self.engine.begin() as conn:
            conn.execute(insert(web_users).values(
                username=username,
                public_key=public_key,
                wrapped_priv=wrapped_priv,
                wrap_iv=wrap_iv,
                salt_auth=salt_auth,
                salt_wrap=salt_wrap,
                auth_iter=auth_iter,
                wrap_iter=wrap_iter,
                pwd_salt=pwd_salt,
                pwd_verifier=pwd_verifier,
                created_at=created_at,
            ))

    def verify_auth_key(self, username: str, auth_key: bytes) -> bool:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(web_users.c.pwd_salt, web_users.c.pwd_verifier)
                .where(web_users.c.username == username)
            ).first()
        if not row:
            # Constant-ish work even for unknown users to blunt enumeration timing.
            self._verifier(auth_key, b"\x00" * 16)
            return False
        expected = self._verifier(auth_key, row.pwd_salt)
        return hmac.compare_digest(expected, row.pwd_verifier)

    def get_login_params(self, username: str) -> Optional[Tuple[bytes, int]]:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(web_users.c.salt_auth, web_users.c.auth_iter)
                .where(web_users.c.username == username)
            ).first()
            return (row.salt_auth, int(row.auth_iter)) if row else None

    def get_user(self, username: str) -> Optional[WebUser]:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(
                    web_users.c.username, web_users.c.public_key, web_users.c.wrapped_priv,
                    web_users.c.wrap_iv, web_users.c.salt_auth, web_users.c.salt_wrap,
                    web_users.c.auth_iter, web_users.c.wrap_iter,
                ).where(web_users.c.username == username)
            ).first()
        if not row:
            return None
        return WebUser(
            username=row.username,
            public_key=row.public_key,
            wrapped_priv=row.wrapped_priv,
            wrap_iv=row.wrap_iv,
            salt_auth=row.salt_auth,
            salt_wrap=row.salt_wrap,
            auth_iter=int(row.auth_iter),
            wrap_iter=int(row.wrap_iter),
        )

    def get_public_key(self, username: str) -> Optional[bytes]:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(web_users.c.public_key).where(web_users.c.username == username)
            ).first()
            return row.public_key if row else None

    def list_users(self, exclude: Optional[str] = None) -> List[str]:
        stmt = select(web_users.c.username).order_by(web_users.c.username)
        if exclude:
            stmt = stmt.where(web_users.c.username != exclude)
        with self.engine.connect() as conn:
            return [r.username for r in conn.execute(stmt)]

    # ---------- Messages ----------
    def insert_message(
        self,
        *,
        sender: str,
        recipient: str,
        enc_sym_key: bytes,
        enc_sym_key_sender: Optional[bytes],
        nonce: bytes,
        ciphertext: bytes,
        msg_hash: bytes,
        signature: bytes,
        created_at: str,
    ) -> int:
        with self.engine.begin() as conn:
            result = conn.execute(insert(web_messages).values(
                sender=sender,
                recipient=recipient,
                enc_sym_key=enc_sym_key,
                enc_sym_key_sender=enc_sym_key_sender,
                nonce=nonce,
                ciphertext=ciphertext,
                msg_hash=msg_hash,
                signature=signature,
                created_at=created_at,
            ))
            return int(result.inserted_primary_key[0])

    def list_inbox(self, recipient: str, limit: int = 100) -> List[Tuple[int, str, str]]:
        stmt = (
            select(web_messages.c.id, web_messages.c.sender, web_messages.c.created_at)
            .where(web_messages.c.recipient == recipient, web_messages.c.deleted_by_recipient == 0)
            .order_by(web_messages.c.created_at.desc())
            .limit(limit)
        )
        with self.engine.connect() as conn:
            return [(int(r.id), r.sender, r.created_at) for r in conn.execute(stmt)]

    def list_sent(self, sender: str, limit: int = 100) -> List[Tuple[int, str, str]]:
        stmt = (
            select(web_messages.c.id, web_messages.c.recipient, web_messages.c.created_at)
            .where(web_messages.c.sender == sender, web_messages.c.deleted_by_sender == 0)
            .order_by(web_messages.c.created_at.desc())
            .limit(limit)
        )
        with self.engine.connect() as conn:
            return [(int(r.id), r.recipient, r.created_at) for r in conn.execute(stmt)]

    def soft_delete(self, msg_id: int, username: str) -> bool:
        """Hide a message from the given user's view. Returns False if the user
        is neither party. Once both sides delete it, the row is purged."""
        with self.engine.begin() as conn:
            row = conn.execute(
                select(web_messages.c.sender, web_messages.c.recipient)
                .where(web_messages.c.id == msg_id)
            ).first()
            if not row:
                return False
            if username == row.recipient:
                conn.execute(update(web_messages).where(web_messages.c.id == msg_id)
                             .values(deleted_by_recipient=1))
            elif username == row.sender:
                conn.execute(update(web_messages).where(web_messages.c.id == msg_id)
                             .values(deleted_by_sender=1))
            else:
                return False
            conn.execute(delete(web_messages).where(
                web_messages.c.id == msg_id,
                web_messages.c.deleted_by_recipient == 1,
                web_messages.c.deleted_by_sender == 1,
            ))
            return True

    def get_message(self, msg_id: int) -> Optional[WebMessage]:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(web_messages).where(web_messages.c.id == msg_id)
            ).first()
        if not row:
            return None
        return WebMessage(
            id=int(row.id),
            sender=row.sender,
            recipient=row.recipient,
            enc_sym_key=row.enc_sym_key,
            enc_sym_key_sender=row.enc_sym_key_sender,
            nonce=row.nonce,
            ciphertext=row.ciphertext,
            msg_hash=row.msg_hash,
            signature=row.signature,
            created_at=row.created_at,
            deleted_by_recipient=bool(row.deleted_by_recipient),
            deleted_by_sender=bool(row.deleted_by_sender),
        )
