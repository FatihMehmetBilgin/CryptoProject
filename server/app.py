"""FastAPI server for the end-to-end encrypted SecureMail web client.

All cryptography happens in the browser. This server only stores opaque blobs
and authenticates users via a client-derived ``auth_key`` (the raw password is
never transmitted).
"""
from __future__ import annotations

import base64
import binascii
import datetime
import secrets
import time
from pathlib import Path
from typing import Dict, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from server.config import settings
from server.store import WebStore

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
TOKEN_TTL_SECONDS = settings.token_ttl_seconds

app = FastAPI(title="SecureMail E2E API", version="1.0")
store = WebStore()

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["*"],
        allow_headers=["*"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
    )
    return resp


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}

# ---------------- Token (session) management ----------------
# token -> (username, expires_at_epoch)
_tokens: Dict[str, Tuple[str, float]] = {}


def _issue_token(username: str) -> str:
    token = secrets.token_urlsafe(32)
    _tokens[token] = (username, time.time() + TOKEN_TTL_SECONDS)
    return token


def current_user(authorization: str = Header(default="")) -> str:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token.")
    token = authorization[len("Bearer ") :]
    entry = _tokens.get(token)
    if not entry:
        raise HTTPException(status_code=401, detail="Invalid token.")
    username, expires = entry
    if time.time() > expires:
        _tokens.pop(token, None)
        raise HTTPException(status_code=401, detail="Token expired.")
    return username


# ---------------- base64 helpers ----------------
def b64d(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as e:
        raise HTTPException(status_code=400, detail="Invalid base64 field.") from e


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _utc_now() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(tzinfo=None)
        .isoformat(timespec="seconds")
        + "Z"
    )


# ---------------- Pydantic models ----------------
class RegisterIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    public_key: str        # b64 SPKI DER
    wrapped_priv: str      # b64 AES-GCM ciphertext of PKCS8 private key
    wrap_iv: str           # b64
    salt_auth: str         # b64
    salt_wrap: str         # b64
    auth_iter: int = Field(ge=1)
    wrap_iter: int = Field(ge=1)
    auth_key: str          # b64 client-derived auth key


class LoginIn(BaseModel):
    username: str
    auth_key: str          # b64


class LoginParamsOut(BaseModel):
    salt_auth: str
    auth_iter: int


class LoginOut(BaseModel):
    token: str
    username: str
    public_key: str
    wrapped_priv: str
    wrap_iv: str
    salt_wrap: str
    wrap_iter: int


class SendIn(BaseModel):
    recipient: str
    enc_sym_key: str
    enc_sym_key_sender: str | None = None  # AES key wrapped to the sender (Sent box)
    nonce: str
    ciphertext: str
    msg_hash: str
    signature: str
    created_at: str  # client-generated; part of the signed payload


class InboxItem(BaseModel):
    id: int
    sender: str
    created_at: str


class InboxItem2(BaseModel):
    id: int
    party: str        # sender (for inbox) or recipient (for sent)
    created_at: str


class MessageOut(BaseModel):
    id: int
    sender: str
    recipient: str
    sender_public_key: str
    enc_sym_key: str
    enc_sym_key_sender: str | None
    nonce: str
    ciphertext: str
    msg_hash: str
    signature: str
    created_at: str
    viewer_role: str  # "recipient" or "sender" — tells client which key to use


# ---------------- Routes: auth ----------------
@app.post("/api/register")
def register(body: RegisterIn) -> dict:
    if store.user_exists(body.username):
        raise HTTPException(status_code=409, detail="Username already exists.")
    store.create_user(
        username=body.username,
        public_key=b64d(body.public_key),
        wrapped_priv=b64d(body.wrapped_priv),
        wrap_iv=b64d(body.wrap_iv),
        salt_auth=b64d(body.salt_auth),
        salt_wrap=b64d(body.salt_wrap),
        auth_iter=body.auth_iter,
        wrap_iter=body.wrap_iter,
        auth_key=b64d(body.auth_key),
        created_at=_utc_now(),
    )
    return {"ok": True}


@app.get("/api/login-params/{username}", response_model=LoginParamsOut)
def login_params(username: str) -> LoginParamsOut:
    params = store.get_login_params(username)
    if not params:
        # Return a deterministic dummy salt to avoid trivial user enumeration.
        import hashlib
        dummy = hashlib.sha256(("dummy:" + username).encode()).digest()[:16]
        return LoginParamsOut(salt_auth=b64e(dummy), auth_iter=200_000)
    salt_auth, auth_iter = params
    return LoginParamsOut(salt_auth=b64e(salt_auth), auth_iter=auth_iter)


@app.post("/api/login", response_model=LoginOut)
def login(body: LoginIn) -> LoginOut:
    if not store.verify_auth_key(body.username, b64d(body.auth_key)):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    user = store.get_user(body.username)
    assert user is not None
    token = _issue_token(user.username)
    return LoginOut(
        token=token,
        username=user.username,
        public_key=b64e(user.public_key),
        wrapped_priv=b64e(user.wrapped_priv),
        wrap_iv=b64e(user.wrap_iv),
        salt_wrap=b64e(user.salt_wrap),
        wrap_iter=user.wrap_iter,
    )


# ---------------- Routes: directory ----------------
@app.get("/api/users")
def list_users(me: str = Depends(current_user)) -> list[str]:
    return store.list_users(exclude=me)


@app.get("/api/users/{username}/public-key")
def get_public_key(username: str, _me: str = Depends(current_user)) -> dict:
    pk = store.get_public_key(username)
    if not pk:
        raise HTTPException(status_code=404, detail="User not found.")
    return {"username": username, "public_key": b64e(pk)}


# ---------------- Routes: messages ----------------
@app.post("/api/messages")
def send_message(body: SendIn, me: str = Depends(current_user)) -> dict:
    if body.recipient == me:
        raise HTTPException(status_code=400, detail="Cannot send to yourself.")
    if not store.get_public_key(body.recipient):
        raise HTTPException(status_code=404, detail="Recipient not found.")
    msg_id = store.insert_message(
        sender=me,
        recipient=body.recipient,
        enc_sym_key=b64d(body.enc_sym_key),
        enc_sym_key_sender=b64d(body.enc_sym_key_sender) if body.enc_sym_key_sender else None,
        nonce=b64d(body.nonce),
        ciphertext=b64d(body.ciphertext),
        msg_hash=b64d(body.msg_hash),
        signature=b64d(body.signature),
        created_at=body.created_at,
    )
    return {"id": msg_id}


@app.get("/api/messages", response_model=list[InboxItem])
def inbox(me: str = Depends(current_user)) -> list[InboxItem]:
    return [
        InboxItem(id=i, sender=s, created_at=c)
        for (i, s, c) in store.list_inbox(me)
    ]


@app.get("/api/sent", response_model=list[InboxItem2])
def sent(me: str = Depends(current_user)) -> list[InboxItem2]:
    return [
        InboxItem2(id=i, party=r, created_at=c)
        for (i, r, c) in store.list_sent(me)
    ]


@app.get("/api/messages/{msg_id}", response_model=MessageOut)
def read_message(msg_id: int, me: str = Depends(current_user)) -> MessageOut:
    msg = store.get_message(msg_id)
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found.")
    if me == msg.recipient:
        role = "recipient"
        if msg.deleted_by_recipient:
            raise HTTPException(status_code=404, detail="Message not found.")
    elif me == msg.sender:
        role = "sender"
        if msg.deleted_by_sender:
            raise HTTPException(status_code=404, detail="Message not found.")
        if not msg.enc_sym_key_sender:
            raise HTTPException(status_code=404, detail="No readable Sent copy for this message.")
    else:
        raise HTTPException(status_code=403, detail="Access denied.")
    sender_pk = store.get_public_key(msg.sender)
    if not sender_pk:
        raise HTTPException(status_code=404, detail="Sender key missing.")
    return MessageOut(
        id=msg.id,
        sender=msg.sender,
        recipient=msg.recipient,
        sender_public_key=b64e(sender_pk),
        enc_sym_key=b64e(msg.enc_sym_key),
        enc_sym_key_sender=b64e(msg.enc_sym_key_sender) if msg.enc_sym_key_sender else None,
        nonce=b64e(msg.nonce),
        ciphertext=b64e(msg.ciphertext),
        msg_hash=b64e(msg.msg_hash),
        signature=b64e(msg.signature),
        created_at=msg.created_at,
        viewer_role=role,
    )


@app.delete("/api/messages/{msg_id}")
def delete_message(msg_id: int, me: str = Depends(current_user)) -> dict:
    if not store.soft_delete(msg_id, me):
        raise HTTPException(status_code=404, detail="Message not found.")
    return {"ok": True}


# ---------------- Static web client ----------------
@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(WEB_DIR / "index.html"))


if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")
