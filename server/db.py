"""SQLAlchemy schema for the web server.

Defined with portable Core types (LargeBinary -> BLOB/BYTEA, Integer PK ->
AUTOINCREMENT/SERIAL) so the exact same definitions run on SQLite and Postgres.
This metadata is the single source of truth shared by the store and by Alembic.
"""
from __future__ import annotations

from sqlalchemy import (
    Column, ForeignKey, Index, Integer, LargeBinary, MetaData, String, Table, Text,
)

metadata = MetaData()

web_users = Table(
    "web_users",
    metadata,
    Column("username", String(64), primary_key=True),
    Column("public_key", LargeBinary, nullable=False),
    Column("wrapped_priv", LargeBinary, nullable=False),
    Column("wrap_iv", LargeBinary, nullable=False),
    Column("salt_auth", LargeBinary, nullable=False),
    Column("salt_wrap", LargeBinary, nullable=False),
    Column("auth_iter", Integer, nullable=False),
    Column("wrap_iter", Integer, nullable=False),
    Column("pwd_salt", LargeBinary, nullable=False),
    Column("pwd_verifier", LargeBinary, nullable=False),
    Column("created_at", Text, nullable=False),
)

web_messages = Table(
    "web_messages",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("sender", String(64), ForeignKey("web_users.username", ondelete="CASCADE"), nullable=False),
    Column("recipient", String(64), ForeignKey("web_users.username", ondelete="CASCADE"), nullable=False),
    Column("enc_sym_key", LargeBinary, nullable=False),
    Column("enc_sym_key_sender", LargeBinary, nullable=True),
    Column("nonce", LargeBinary, nullable=False),
    Column("ciphertext", LargeBinary, nullable=False),
    Column("msg_hash", LargeBinary, nullable=False),
    Column("signature", LargeBinary, nullable=False),
    Column("created_at", Text, nullable=False),
    Column("deleted_by_recipient", Integer, nullable=False, server_default="0"),
    Column("deleted_by_sender", Integer, nullable=False, server_default="0"),
    Index("idx_web_messages_recipient", "recipient", "created_at"),
    Index("idx_web_messages_sender", "sender", "created_at"),
)
