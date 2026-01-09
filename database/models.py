from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class UserRow:
    username: str
    salt: bytes
    iterations: int
    pwd_hash: bytes
    public_key_pem: bytes
    private_key_pem_encrypted: bytes | None
    created_at: str
    failed_attempts: int
    last_failed_at: str | None
    locked_until: str | None


@dataclass(frozen=True)
class MessageRow:
    id: int
    sender: str
    recipient: str
    enc_sym_key: bytes
    nonce: bytes
    ciphertext: bytes
    msg_hash: bytes | None
    signature: bytes
    created_at: str