"""End-to-end tests for the FastAPI server.

These emulate, in Python, exactly what the browser client does with WebCrypto:
derive auth/wrap keys via PBKDF2, wrap the private key with AES-GCM, and run a
full encrypt -> store -> fetch -> decrypt/verify round trip. They both validate
the server contract and pin down the crypto scheme the JS client must match.
"""
from __future__ import annotations

import base64
import hashlib
import os

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from backend.crypto import build_aad, build_data_to_sign
import server.app as app_module
from server.store import WebStore

AUTH_ITER = 50_000   # smaller in tests for speed
WRAP_ITER = 50_000


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def ub64(s: str) -> bytes:
    return base64.b64decode(s)


@pytest.fixture()
def client(tmp_path):
    app_module.store = WebStore(path=str(tmp_path / "web.db"))
    app_module._tokens.clear()
    return TestClient(app_module.app)


class Identity:
    """A client-side identity: keypair + derived secrets, like the browser."""

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password.encode()
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pub = self.priv.public_key()
        self.salt_auth = os.urandom(16)
        self.salt_wrap = os.urandom(16)
        self.wrap_iv = os.urandom(12)

    def _pbkdf2(self, salt: bytes, iters: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", self.password, salt, iters, 32)

    @property
    def auth_key(self) -> bytes:
        return self._pbkdf2(self.salt_auth, AUTH_ITER)

    @property
    def wrap_key(self) -> bytes:
        return self._pbkdf2(self.salt_wrap, WRAP_ITER)

    def public_spki(self) -> bytes:
        return self.pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def wrapped_priv(self) -> bytes:
        pkcs8 = self.priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return AESGCM(self.wrap_key).encrypt(self.wrap_iv, pkcs8, None)

    def register_payload(self) -> dict:
        return {
            "username": self.username,
            "public_key": b64(self.public_spki()),
            "wrapped_priv": b64(self.wrapped_priv()),
            "wrap_iv": b64(self.wrap_iv),
            "salt_auth": b64(self.salt_auth),
            "salt_wrap": b64(self.salt_wrap),
            "auth_iter": AUTH_ITER,
            "wrap_iter": WRAP_ITER,
            "auth_key": b64(self.auth_key),
        }


def register(client, ident: Identity):
    r = client.post("/api/register", json=ident.register_payload())
    assert r.status_code == 200, r.text


def login(client, ident: Identity) -> str:
    r = client.post("/api/login", json={
        "username": ident.username, "auth_key": b64(ident.auth_key),
    })
    assert r.status_code == 200, r.text
    return r.json()["token"]


def encrypt_for(sender: Identity, recipient_pub_spki: bytes, recipient: str,
                plaintext: str, created_at: str) -> dict:
    """Mirror of the browser send path."""
    recipient_pub = serialization.load_der_public_key(recipient_pub_spki)
    pt = plaintext.encode()
    aad = build_aad(sender.username, recipient, created_at)

    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, pt, aad)

    def oaep(pub, data):
        return pub.encrypt(
            data,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )

    enc_sym_key = oaep(recipient_pub, aes_key)
    enc_sym_key_sender = oaep(sender.pub, aes_key)  # Sent-box copy
    msg_hash = hashlib.sha256(pt).digest()
    data_to_sign = build_data_to_sign(
        sender.username, recipient, created_at, nonce, ciphertext, enc_sym_key, msg_hash,
    )
    signature = sender.priv.sign(
        data_to_sign,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return {
        "recipient": recipient,
        "enc_sym_key": b64(enc_sym_key),
        "enc_sym_key_sender": b64(enc_sym_key_sender),
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
        "msg_hash": b64(msg_hash),
        "signature": b64(signature),
        "created_at": created_at,
    }


def decrypt_and_verify(viewer: Identity, payload: dict) -> tuple[str, bool, bool]:
    """Mirror of the browser read path. Returns (plaintext, sig_ok, hash_ok).

    Works for both the recipient and the sender (Sent box), picking the wrapped
    key the viewer can open based on viewer_role.
    """
    enc_sym_key = ub64(payload["enc_sym_key"])  # recipient's copy (also signed)
    use_sender = payload.get("viewer_role") == "sender"
    enc_to_open = ub64(payload["enc_sym_key_sender"]) if use_sender else enc_sym_key
    nonce = ub64(payload["nonce"])
    ciphertext = ub64(payload["ciphertext"])
    msg_hash = ub64(payload["msg_hash"])
    signature = ub64(payload["signature"])
    sender = payload["sender"]
    sender_pub = serialization.load_der_public_key(ub64(payload["sender_public_key"]))

    aes_key = viewer.priv.decrypt(
        enc_to_open,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None),
    )
    aad = build_aad(sender, payload["recipient"], payload["created_at"])
    pt = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)

    hash_ok = hashlib.sha256(pt).digest() == msg_hash
    data = build_data_to_sign(sender, payload["recipient"], payload["created_at"],
                              nonce, ciphertext, enc_sym_key, msg_hash)
    sig_ok = True
    try:
        sender_pub.verify(
            signature, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    except Exception:
        sig_ok = False
    return pt.decode(), sig_ok, hash_ok


# ---------------- Tests ----------------
def test_register_and_duplicate(client):
    alice = Identity("alice", "S3cret!")
    register(client, alice)
    r = client.post("/api/register", json=alice.register_payload())
    assert r.status_code == 409


def test_login_wrong_password(client):
    alice = Identity("alice", "right")
    register(client, alice)
    r = client.post("/api/login", json={"username": "alice", "auth_key": b64(os.urandom(32))})
    assert r.status_code == 401


def test_protected_routes_require_token(client):
    assert client.get("/api/users").status_code == 401
    assert client.get("/api/messages").status_code == 401


def test_health_endpoint(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_security_headers_present(client):
    r = client.get("/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in r.headers


def test_full_e2e_roundtrip(client):
    alice = Identity("alice", "alicepw")
    bob = Identity("bob", "bobpw")
    register(client, alice)
    register(client, bob)

    a_tok = login(client, alice)
    b_tok = login(client, bob)

    # Alice fetches Bob's public key.
    r = client.get("/api/users/bob/public-key", headers={"Authorization": f"Bearer {a_tok}"})
    assert r.status_code == 200
    bob_pub = ub64(r.json()["public_key"])

    payload = encrypt_for(alice, bob_pub, "bob", "meet at noon", "2026-06-15T10:00:00Z")
    r = client.post("/api/messages", json=payload, headers={"Authorization": f"Bearer {a_tok}"})
    assert r.status_code == 200
    msg_id = r.json()["id"]

    # Bob reads inbox + message.
    r = client.get("/api/messages", headers={"Authorization": f"Bearer {b_tok}"})
    assert [m["id"] for m in r.json()] == [msg_id]

    r = client.get(f"/api/messages/{msg_id}", headers={"Authorization": f"Bearer {b_tok}"})
    assert r.status_code == 200
    plaintext, sig_ok, hash_ok = decrypt_and_verify(bob, r.json())
    assert plaintext == "meet at noon"
    assert sig_ok is True
    assert hash_ok is True


def test_non_recipient_cannot_read(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    carol = Identity("carol", "c")
    for i in (alice, bob, carol):
        register(client, i)
    a_tok, c_tok = login(client, alice), login(client, carol)

    bob_pub = ub64(client.get(
        "/api/users/bob/public-key", headers={"Authorization": f"Bearer {a_tok}"}
    ).json()["public_key"])
    payload = encrypt_for(alice, bob_pub, "bob", "secret", "2026-06-15T10:00:00Z")
    msg_id = client.post("/api/messages", json=payload,
                         headers={"Authorization": f"Bearer {a_tok}"}).json()["id"]

    r = client.get(f"/api/messages/{msg_id}", headers={"Authorization": f"Bearer {c_tok}"})
    assert r.status_code == 403


def _auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_sent_box_sender_can_read_own_message(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    register(client, alice)
    register(client, bob)
    a_tok = login(client, alice)

    bob_pub = ub64(client.get("/api/users/bob/public-key", headers=_auth(a_tok)).json()["public_key"])
    payload = encrypt_for(alice, bob_pub, "bob", "from alice", "2026-06-15T10:00:00Z")
    msg_id = client.post("/api/messages", json=payload, headers=_auth(a_tok)).json()["id"]

    sent = client.get("/api/sent", headers=_auth(a_tok)).json()
    assert [(m["id"], m["party"]) for m in sent] == [(msg_id, "bob")]

    msg = client.get(f"/api/messages/{msg_id}", headers=_auth(a_tok)).json()
    assert msg["viewer_role"] == "sender"
    plaintext, sig_ok, hash_ok = decrypt_and_verify(alice, msg)
    assert (plaintext, sig_ok, hash_ok) == ("from alice", True, True)


def test_multi_recipient_send(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    carol = Identity("carol", "c")
    for i in (alice, bob, carol):
        register(client, i)
    a_tok = login(client, alice)
    b_tok = login(client, bob)
    c_tok = login(client, carol)

    for name, ident in (("bob", bob), ("carol", carol)):
        pub = ub64(client.get(f"/api/users/{name}/public-key", headers=_auth(a_tok)).json()["public_key"])
        payload = encrypt_for(alice, pub, name, "broadcast", "2026-06-15T10:00:00Z")
        assert client.post("/api/messages", json=payload, headers=_auth(a_tok)).status_code == 200

    assert len(client.get("/api/messages", headers=_auth(b_tok)).json()) == 1
    assert len(client.get("/api/messages", headers=_auth(c_tok)).json()) == 1
    assert len(client.get("/api/sent", headers=_auth(a_tok)).json()) == 2


def test_soft_delete_is_per_user(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    register(client, alice)
    register(client, bob)
    a_tok = login(client, alice)
    b_tok = login(client, bob)

    bob_pub = ub64(client.get("/api/users/bob/public-key", headers=_auth(a_tok)).json()["public_key"])
    payload = encrypt_for(alice, bob_pub, "bob", "delete me", "2026-06-15T10:00:00Z")
    msg_id = client.post("/api/messages", json=payload, headers=_auth(a_tok)).json()["id"]

    # Bob deletes from inbox; Alice's Sent copy survives.
    assert client.delete(f"/api/messages/{msg_id}", headers=_auth(b_tok)).status_code == 200
    assert client.get("/api/messages", headers=_auth(b_tok)).json() == []
    assert len(client.get("/api/sent", headers=_auth(a_tok)).json()) == 1
    # Bob can no longer read it (gone for him).
    assert client.get(f"/api/messages/{msg_id}", headers=_auth(b_tok)).status_code == 404

    # Alice also deletes -> row is purged entirely.
    assert client.delete(f"/api/messages/{msg_id}", headers=_auth(a_tok)).status_code == 200
    assert client.get("/api/sent", headers=_auth(a_tok)).json() == []
    assert client.get(f"/api/messages/{msg_id}", headers=_auth(a_tok)).status_code == 404


def test_stranger_cannot_delete(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    carol = Identity("carol", "c")
    for i in (alice, bob, carol):
        register(client, i)
    a_tok = login(client, alice)
    c_tok = login(client, carol)

    bob_pub = ub64(client.get("/api/users/bob/public-key", headers=_auth(a_tok)).json()["public_key"])
    payload = encrypt_for(alice, bob_pub, "bob", "x", "2026-06-15T10:00:00Z")
    msg_id = client.post("/api/messages", json=payload, headers=_auth(a_tok)).json()["id"]

    # Carol is neither sender nor recipient.
    assert client.delete(f"/api/messages/{msg_id}", headers=_auth(c_tok)).status_code == 404


def test_tamper_breaks_signature_and_gcm(client):
    alice = Identity("alice", "a")
    bob = Identity("bob", "b")
    register(client, alice)
    register(client, bob)
    a_tok, b_tok = login(client, alice), login(client, bob)

    bob_pub = ub64(client.get(
        "/api/users/bob/public-key", headers={"Authorization": f"Bearer {a_tok}"}
    ).json()["public_key"])
    payload = encrypt_for(alice, bob_pub, "bob", "trust me", "2026-06-15T10:00:00Z")
    msg_id = client.post("/api/messages", json=payload,
                         headers={"Authorization": f"Bearer {a_tok}"}).json()["id"]

    fetched = client.get(
        f"/api/messages/{msg_id}", headers={"Authorization": f"Bearer {b_tok}"}
    ).json()
    # Flip a ciphertext bit -> AES-GCM auth must fail.
    ct = bytearray(ub64(fetched["ciphertext"]))
    ct[0] ^= 0x01
    fetched["ciphertext"] = b64(bytes(ct))
    with pytest.raises(Exception):
        decrypt_and_verify(bob, fetched)
