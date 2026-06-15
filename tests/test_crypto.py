"""Unit tests for the low-level crypto primitives in backend.crypto."""
from __future__ import annotations

import pytest

from backend import crypto


PASSWORD = b"correct horse battery staple"


@pytest.fixture(scope="module")
def keypair() -> crypto.RSAKeyPair:
    # 2048-bit keygen is slow; build once per module.
    return crypto.generate_rsa_keypair(password=PASSWORD)


# ---------- Packing helpers ----------
def test_pack_fields_is_unambiguous():
    # ["ab", ""] and ["a", "b"] must not collide once length-prefixed.
    a = crypto.pack_fields([b"ab", b""])
    b = crypto.pack_fields([b"a", b"b"])
    assert a != b


def test_u32_rejects_out_of_range():
    with pytest.raises(ValueError):
        crypto._u32(-1)
    with pytest.raises(ValueError):
        crypto._u32(0x1_0000_0000)


# ---------- AES-256-GCM ----------
def test_aes_gcm_roundtrip():
    aad = crypto.build_aad("alice", "bob", "2026-01-01T00:00:00Z")
    res = crypto.aes_gcm_encrypt(b"hello world", aad=aad)
    assert len(res.key) == 32
    assert len(res.nonce) == 12
    pt = crypto.aes_gcm_decrypt(res.key, res.nonce, res.ciphertext, aad=aad)
    assert pt == b"hello world"


def test_aes_gcm_rejects_tampered_ciphertext():
    aad = crypto.build_aad("alice", "bob", "2026-01-01T00:00:00Z")
    res = crypto.aes_gcm_encrypt(b"secret", aad=aad)
    tampered = bytearray(res.ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(Exception):
        crypto.aes_gcm_decrypt(res.key, res.nonce, bytes(tampered), aad=aad)


def test_aes_gcm_rejects_wrong_aad():
    aad = crypto.build_aad("alice", "bob", "2026-01-01T00:00:00Z")
    res = crypto.aes_gcm_encrypt(b"secret", aad=aad)
    other = crypto.build_aad("alice", "eve", "2026-01-01T00:00:00Z")
    with pytest.raises(Exception):
        crypto.aes_gcm_decrypt(res.key, res.nonce, res.ciphertext, aad=other)


def test_aes_gcm_unique_nonces():
    aad = crypto.build_aad("a", "b", "t")
    nonces = {crypto.aes_gcm_encrypt(b"x", aad=aad).nonce for _ in range(100)}
    assert len(nonces) == 100


# ---------- RSA-OAEP ----------
def test_rsa_oaep_roundtrip(keypair):
    secret = b"0" * 32
    enc = crypto.rsa_oaep_encrypt(keypair.public_pem, secret)
    dec = crypto.rsa_oaep_decrypt(keypair.private_pem_encrypted, PASSWORD, enc)
    assert dec == secret


def test_rsa_oaep_wrong_password_fails(keypair):
    enc = crypto.rsa_oaep_encrypt(keypair.public_pem, b"k" * 32)
    with pytest.raises(Exception):
        crypto.rsa_oaep_decrypt(keypair.private_pem_encrypted, b"wrong-pass", enc)


# ---------- RSA-PSS ----------
def test_rsa_pss_sign_verify(keypair):
    data = b"sign me"
    sig = crypto.rsa_pss_sign(keypair.private_pem_encrypted, PASSWORD, data)
    assert crypto.rsa_pss_verify(keypair.public_pem, sig, data) is True


def test_rsa_pss_rejects_tampered_data(keypair):
    sig = crypto.rsa_pss_sign(keypair.private_pem_encrypted, PASSWORD, b"sign me")
    assert crypto.rsa_pss_verify(keypair.public_pem, sig, b"sign ME") is False


def test_rsa_pss_rejects_foreign_key(keypair):
    other = crypto.generate_rsa_keypair(password=PASSWORD)
    sig = crypto.rsa_pss_sign(keypair.private_pem_encrypted, PASSWORD, b"data")
    assert crypto.rsa_pss_verify(other.public_pem, sig, b"data") is False


def test_sha256_digest_matches_known_vector():
    # SHA-256("abc")
    assert (
        crypto.sha256_digest(b"abc").hex()
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
