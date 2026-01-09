from __future__ import annotations

import secrets
import hashlib
from dataclasses import dataclass
from typing import Iterable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


def sha256_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------- Packing Helpers (for unambiguous signing) ----------
def _u32(n: int) -> bytes:
    if n < 0 or n > 0xFFFFFFFF:
        raise ValueError("Length out of range")
    return n.to_bytes(4, "big")


def pack_fields(fields: Iterable[bytes]) -> bytes:
    out = bytearray()
    for f in fields:
        out += _u32(len(f))
        out += f
    return bytes(out)


def build_aad(sender: str, recipient: str, created_at: str) -> bytes:
    return pack_fields(
        [
            b"securemail-aad-v1",
            sender.encode("utf-8"),
            recipient.encode("utf-8"),
            created_at.encode("utf-8"),
        ]
    )


def build_data_to_sign(
    sender: str,
    recipient: str,
    created_at: str,
    nonce: bytes,
    ciphertext: bytes,
    enc_sym_key: bytes,
    msg_hash: bytes,
) -> bytes:
    """
    Assignment compliance: The hash is included inside the data being signed.
    We also include other fields to prevent packet swapping/tampering.
    """
    return pack_fields(
        [
            b"securemail-sign-v2",
            sender.encode("utf-8"),
            recipient.encode("utf-8"),
            created_at.encode("utf-8"),
            nonce,
            ciphertext,
            enc_sym_key,
            msg_hash,
        ]
    )


# ---------- RSA Keypair ----------
@dataclass(frozen=True)
class RSAKeyPair:
    public_pem: bytes
    private_pem_encrypted: bytes


def generate_rsa_keypair(password: bytes, key_size: int = 2048) -> RSAKeyPair:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    pub = priv.public_key()

    public_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_pem_enc = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )
    return RSAKeyPair(public_pem=public_pem, private_pem_encrypted=private_pem_enc)


def load_public_key(pem: bytes):
    return serialization.load_pem_public_key(pem)


def load_private_key(pem_encrypted: bytes, password: bytes):
    return serialization.load_pem_private_key(pem_encrypted, password=password)


# ---------- AES-256-GCM ----------
@dataclass(frozen=True)
class GcmResult:
    key: bytes
    nonce: bytes
    ciphertext: bytes


def aes_gcm_encrypt(plaintext: bytes, aad: bytes) -> GcmResult:
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, plaintext, aad)
    return GcmResult(key=key, nonce=nonce, ciphertext=ct)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext, aad)


# ---------- RSA-OAEP (SHA-256) ----------
def rsa_oaep_encrypt(pub_pem: bytes, data: bytes) -> bytes:
    pub = load_public_key(pub_pem)
    return pub.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_oaep_decrypt(priv_pem_encrypted: bytes, password: bytes, enc: bytes) -> bytes:
    priv = load_private_key(priv_pem_encrypted, password=password)
    return priv.decrypt(
        enc,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ---------- RSA-PSS (SHA-256) ----------
def rsa_pss_sign(priv_pem_encrypted: bytes, password: bytes, data: bytes) -> bytes:
    priv = load_private_key(priv_pem_encrypted, password=password)
    return priv.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_pss_verify(pub_pem: bytes, signature: bytes, data: bytes) -> bool:
    pub = load_public_key(pub_pem)
    try:
        pub.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False