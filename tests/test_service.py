"""Integration tests: auth + service end-to-end against a temp SQLite DB."""
from __future__ import annotations

import pytest

from backend.auth import register_user, login_user, MAX_ATTEMPTS_BEFORE_LOCK
from backend.keystore import KeyStore
from backend.service import SecureMailService
from database.db import Database


@pytest.fixture()
def env(tmp_path):
    db = Database(path=str(tmp_path / "test.db"))
    db.init_schema()
    keystore = KeyStore(base_dir=str(tmp_path / "keys"))
    service = SecureMailService(db=db)
    return db, keystore, service


def _make_user(env, name, password="Sup3rSecret!"):
    db, keystore, _ = env
    register_user(db, keystore, name, password)
    return login_user(db, keystore, name, password)


def test_register_and_login(env):
    sess = _make_user(env, "alice")
    assert sess.username == "alice"
    assert sess.private_key_pem_encrypted


def test_duplicate_registration_rejected(env):
    db, keystore, _ = env
    register_user(db, keystore, "alice", "pw12345")
    with pytest.raises(ValueError):
        register_user(db, keystore, "alice", "other")


def test_wrong_password_rejected(env):
    db, keystore, _ = env
    register_user(db, keystore, "alice", "right-pass")
    with pytest.raises(ValueError):
        login_user(db, keystore, "alice", "wrong-pass")


def test_account_locks_after_max_attempts(env):
    db, keystore, _ = env
    register_user(db, keystore, "alice", "right-pass")
    for _ in range(MAX_ATTEMPTS_BEFORE_LOCK - 1):
        with pytest.raises(ValueError):
            login_user(db, keystore, "alice", "bad")
    # The attempt that hits the threshold reports a lockout.
    with pytest.raises(ValueError, match="locked"):
        login_user(db, keystore, "alice", "bad")
    # Even the correct password is refused while locked.
    with pytest.raises(ValueError, match="locked"):
        login_user(db, keystore, "alice", "right-pass")


def test_send_and_read_message(env):
    _, _, service = env
    alice = _make_user(env, "alice")
    bob = _make_user(env, "bob")

    msg_id = service.send_message(alice, "bob", "hi bob")
    res = service.read_message(bob, msg_id)

    assert res.plaintext == "hi bob"
    assert res.signature_valid is True
    assert res.hash_valid is True


def test_non_recipient_cannot_read(env):
    _, _, service = env
    alice = _make_user(env, "alice")
    _make_user(env, "bob")
    carol = _make_user(env, "carol")

    msg_id = service.send_message(alice, "bob", "private")
    with pytest.raises(PermissionError):
        service.read_message(carol, msg_id)


def test_send_to_unknown_recipient_fails(env):
    _, _, service = env
    alice = _make_user(env, "alice")
    with pytest.raises(ValueError):
        service.send_message(alice, "ghost", "hello?")


def test_tampered_ciphertext_detected(env):
    db, _, service = env
    alice = _make_user(env, "alice")
    bob = _make_user(env, "bob")
    msg_id = service.send_message(alice, "bob", "trust me")

    # Flip a bit in the stored ciphertext directly in the DB.
    with db.connect() as conn:
        row = conn.execute("SELECT ciphertext FROM messages WHERE id=?", (msg_id,)).fetchone()
        ct = bytearray(row["ciphertext"])
        ct[0] ^= 0x01
        conn.execute("UPDATE messages SET ciphertext=? WHERE id=?", (bytes(ct), msg_id))

    # AES-GCM tag must fail -> service raises.
    with pytest.raises(ValueError):
        service.read_message(bob, msg_id)


def test_list_inbox_only_shows_recipient_messages(env):
    _, _, service = env
    alice = _make_user(env, "alice")
    bob = _make_user(env, "bob")
    service.send_message(alice, "bob", "one")
    service.send_message(alice, "bob", "two")

    inbox = service.list_inbox(bob)
    assert len(inbox) == 2
    assert service.list_inbox(alice) == []
