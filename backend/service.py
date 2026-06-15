from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import List, Tuple

from cryptography.exceptions import InvalidTag

from backend.auth import AuthSession
from backend.crypto import (
    build_aad,
    build_data_to_sign,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    rsa_oaep_encrypt,
    rsa_oaep_decrypt,
    rsa_pss_sign,
    rsa_pss_verify,
    sha256_digest,
)
from database.db import Database
from database.models import MessageRow


def utc_now() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(tzinfo=None)
        .isoformat(timespec="seconds")
        + "Z"
    )


@dataclass(frozen=True)
class ReadResult:
    msg: MessageRow
    plaintext: str
    signature_valid: bool
    hash_valid: bool


class SecureMailService:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.init_schema()

    def list_recipients(self, session: AuthSession) -> List[str]:
        return self.db.list_users(exclude=session.username)

    def send_message(self, session: AuthSession, recipient: str, plaintext: str) -> int:
        sender = session.username
        created_at = utc_now()

        rec_pub = self.db.get_public_key(recipient)
        if not rec_pub:
            raise ValueError("Recipient not found.")

        aad = build_aad(sender, recipient, created_at)

        pt_bytes = plaintext.encode("utf-8")
        msg_hash = sha256_digest(pt_bytes)  # Assignment requirement: generate hash

        gcm = aes_gcm_encrypt(pt_bytes, aad=aad)

        # Encrypt symmetric key for recipient (RSA-OAEP)
        enc_sym_key = rsa_oaep_encrypt(rec_pub, gcm.key)

        # Sign packet + msg_hash (RSA-PSS)
        data_to_sign = build_data_to_sign(
            sender=sender,
            recipient=recipient,
            created_at=created_at,
            nonce=gcm.nonce,
            ciphertext=gcm.ciphertext,
            enc_sym_key=enc_sym_key,
            msg_hash=msg_hash,
        )
        signature = rsa_pss_sign(
            session.private_key_pem_encrypted,
            session.password_bytes,
            data_to_sign,
        )

        msg_id = self.db.insert_message(
            sender=sender,
            recipient=recipient,
            enc_sym_key=enc_sym_key,
            nonce=gcm.nonce,
            ciphertext=gcm.ciphertext,
            msg_hash=msg_hash,
            signature=signature,
            created_at=created_at,
        )
        return msg_id

    def list_inbox(self, session: AuthSession, limit: int = 50) -> List[Tuple[int, str, str]]:
        return self.db.list_inbox(session.username, limit=limit)

    def read_message(self, session: AuthSession, msg_id: int) -> ReadResult:
        msg = self.db.get_message(msg_id)
        if not msg:
            raise ValueError("Message not found.")
        if msg.recipient != session.username:
            raise PermissionError("Access denied (not the recipient).")

        # 1) Decrypt session key (RSA-OAEP)
        try:
            k_sym = rsa_oaep_decrypt(
                session.private_key_pem_encrypted,
                session.password_bytes,
                msg.enc_sym_key,
            )
        except Exception as e:
            raise ValueError("Failed to decrypt symmetric key (RSA decrypt error).") from e

        # 2) Decrypt content (AES-GCM)
        aad = build_aad(msg.sender, msg.recipient, msg.created_at)
        try:
            pt_bytes = aes_gcm_decrypt(k_sym, msg.nonce, msg.ciphertext, aad=aad)
        except InvalidTag as e:
            # GCM tag invalid -> tamper/wrong key/AAD mismatch
            raise ValueError("Message authentication failed (AES-GCM tag invalid).") from e
        except Exception as e:
            raise ValueError("Failed to decrypt message (AES error).") from e

        plaintext = pt_bytes.decode("utf-8", errors="replace")

        # 3) Verify Hash (Assignment requirement: compare hashes)
        hash_valid = False
        if msg.msg_hash:
            hash_valid = (sha256_digest(pt_bytes) == msg.msg_hash)

        # 4) Signature Verify
        sender_pub = self.db.get_public_key(msg.sender)
        sig_ok = False
        if sender_pub and msg.msg_hash:
            data_to_verify = build_data_to_sign(
                sender=msg.sender,
                recipient=msg.recipient,
                created_at=msg.created_at,
                nonce=msg.nonce,
                ciphertext=msg.ciphertext,
                enc_sym_key=msg.enc_sym_key,
                msg_hash=msg.msg_hash,
            )
            sig_ok = rsa_pss_verify(sender_pub, msg.signature, data_to_verify)

        return ReadResult(
            msg=msg,
            plaintext=plaintext,
            signature_valid=sig_ok,
            hash_valid=hash_valid,
        )