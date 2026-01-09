from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional, List, Tuple

from database.models import UserRow, MessageRow


class Database:
    """
    SQLite database layer:
    - users: username, password hash (PBKDF2), public key, encrypted private key, login attempt tracking.
    - messages: encrypted message package + msg_hash.
    """

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = Path(path) if path else Path("securemail.db")

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    # ---- Schema Helpers (Migration) ----
    @staticmethod
    def _column_exists(conn: sqlite3.Connection, table: str, col: str) -> bool:
        rows = conn.execute(f"PRAGMA table_info({table});").fetchall()
        return any(r["name"] == col for r in rows)

    @staticmethod
    def _add_column(conn: sqlite3.Connection, table: str, col: str, col_def: str) -> None:
        if not Database._column_exists(conn, table, col):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def};")

    def init_schema(self) -> None:
        with self.connect() as conn:
            # Base tables (new installs)
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username        TEXT PRIMARY KEY,
                    salt            BLOB NOT NULL,
                    iterations      INTEGER NOT NULL,
                    pwd_hash        BLOB NOT NULL,
                    public_key_pem  BLOB NOT NULL,

                    -- NEW (may be NULL if migrated from old db):
                    private_key_pem_encrypted BLOB,

                    created_at      TEXT NOT NULL,

                    -- NEW: login attempt tracking
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    last_failed_at  TEXT,
                    locked_until    TEXT
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender          TEXT NOT NULL,
                    recipient       TEXT NOT NULL,
                    enc_sym_key     BLOB NOT NULL,
                    nonce           BLOB NOT NULL,
                    ciphertext      BLOB NOT NULL,

                    -- NEW (may be NULL for old messages):
                    msg_hash        BLOB,

                    signature       BLOB NOT NULL,
                    created_at      TEXT NOT NULL,
                    FOREIGN KEY(sender)    REFERENCES users(username) ON DELETE CASCADE,
                    FOREIGN KEY(recipient) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_messages_recipient_time
                ON messages(recipient, created_at DESC);
                """
            )

            # Migrations for older databases
            self._add_column(conn, "users", "private_key_pem_encrypted", "BLOB")
            self._add_column(conn, "users", "failed_attempts", "INTEGER NOT NULL DEFAULT 0")
            self._add_column(conn, "users", "last_failed_at", "TEXT")
            self._add_column(conn, "users", "locked_until", "TEXT")

            self._add_column(conn, "messages", "msg_hash", "BLOB")

    # ---------- Users ----------
    def user_exists(self, username: str) -> bool:
        with self.connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
            return row is not None

    def insert_user(
        self,
        username: str,
        salt: bytes,
        iterations: int,
        pwd_hash: bytes,
        public_key_pem: bytes,
        private_key_pem_encrypted: bytes,
        created_at: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO users(
                    username, salt, iterations, pwd_hash, public_key_pem,
                    private_key_pem_encrypted, created_at,
                    failed_attempts, last_failed_at, locked_until
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL)
                """,
                (
                    username, salt, iterations, pwd_hash, public_key_pem,
                    private_key_pem_encrypted, created_at,
                ),
            )

    def get_user(self, username: str) -> Optional[UserRow]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    username, salt, iterations, pwd_hash, public_key_pem,
                    private_key_pem_encrypted,
                    created_at,
                    failed_attempts, last_failed_at, locked_until
                FROM users WHERE username=?
                """,
                (username,),
            ).fetchone()
            if not row:
                return None
            return UserRow(
                username=row["username"],
                salt=row["salt"],
                iterations=int(row["iterations"]),
                pwd_hash=row["pwd_hash"],
                public_key_pem=row["public_key_pem"],
                private_key_pem_encrypted=row["private_key_pem_encrypted"],
                created_at=row["created_at"],
                failed_attempts=int(row["failed_attempts"]) if row["failed_attempts"] is not None else 0,
                last_failed_at=row["last_failed_at"],
                locked_until=row["locked_until"],
            )

    def get_public_key(self, username: str) -> Optional[bytes]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT public_key_pem FROM users WHERE username=?",
                (username,),
            ).fetchone()
            return row["public_key_pem"] if row else None

    def get_private_key_encrypted(self, username: str) -> Optional[bytes]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT private_key_pem_encrypted FROM users WHERE username=?",
                (username,),
            ).fetchone()
            return row["private_key_pem_encrypted"] if row else None

    def update_private_key_encrypted(self, username: str, private_key_pem_encrypted: bytes) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE users SET private_key_pem_encrypted=? WHERE username=?",
                (private_key_pem_encrypted, username),
            )

    def set_login_state(
        self,
        username: str,
        failed_attempts: int,
        last_failed_at: str | None,
        locked_until: str | None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts=?, last_failed_at=?, locked_until=?
                WHERE username=?
                """,
                (failed_attempts, last_failed_at, locked_until, username),
            )

    def reset_login_state(self, username: str) -> None:
        self.set_login_state(username, failed_attempts=0, last_failed_at=None, locked_until=None)

    def list_users(self, exclude: Optional[str] = None) -> List[str]:
        with self.connect() as conn:
            if exclude:
                rows = conn.execute(
                    "SELECT username FROM users WHERE username <> ? ORDER BY username ASC",
                    (exclude,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT username FROM users ORDER BY username ASC"
                ).fetchall()
            return [str(r["username"]) for r in rows]

    # ---------- Messages ----------
    def insert_message(
        self,
        sender: str,
        recipient: str,
        enc_sym_key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        msg_hash: bytes,
        signature: bytes,
        created_at: str,
    ) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO messages(
                    sender, recipient, enc_sym_key, nonce, ciphertext, msg_hash, signature, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (sender, recipient, enc_sym_key, nonce, ciphertext, msg_hash, signature, created_at),
            )
            return int(cur.lastrowid)

    def list_inbox(self, recipient: str, limit: int = 50) -> List[Tuple[int, str, str]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, sender, created_at
                FROM messages
                WHERE recipient=?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (recipient, limit),
            ).fetchall()
            return [(int(r["id"]), str(r["sender"]), str(r["created_at"])) for r in rows]

    def get_message(self, msg_id: int) -> Optional[MessageRow]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, sender, recipient, enc_sym_key, nonce, ciphertext, msg_hash, signature, created_at
                FROM messages WHERE id=?
                """,
                (msg_id,),
            ).fetchone()
            if not row:
                return None
            return MessageRow(
                id=int(row["id"]),
                sender=str(row["sender"]),
                recipient=str(row["recipient"]),
                enc_sym_key=row["enc_sym_key"],
                nonce=row["nonce"],
                ciphertext=row["ciphertext"],
                msg_hash=row["msg_hash"],
                signature=row["signature"],
                created_at=str(row["created_at"]),
            )