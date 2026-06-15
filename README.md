# SecureMail (COMP417)

A secure messaging project demonstrating hybrid cryptography (RSA + AES-GCM),
digital signatures, password-based key derivation and account lockout.

It ships in **two flavours that share the same crypto scheme**:

1. **Desktop app** (`ui/`, `backend/`) — a CustomTkinter client. Crypto runs in
   the Python backend; private keys are stored password-encrypted in SQLite.
2. **Web app** (`server/`, `web/`) — an **end-to-end encrypted** client. *All*
   cryptography happens in the browser via WebCrypto; the FastAPI server is a
   blind store that only ever sees ciphertext, public keys and a verifier hash.

## Crypto scheme (shared by both)

| Purpose                | Algorithm                          |
|------------------------|------------------------------------|
| Key transport          | RSA-2048 OAEP (SHA-256)            |
| Message confidentiality| AES-256-GCM (12-byte nonce, AAD)  |
| Authenticity / integrity| RSA-PSS (SHA-256) signature + SHA-256 hash |
| Password → key         | PBKDF2-HMAC-SHA256 (200k iters)   |

The signed payload and the GCM AAD bind sender, recipient, timestamp, nonce,
ciphertext and the wrapped key using length-prefixed framing (`pack_fields`),
so packets cannot be swapped or tampered with undetected.

## Running

### Web app (E2E) — local dev (SQLite)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-web.txt
uvicorn server.app:app --reload
# open http://127.0.0.1:8000
```
Register a couple of users (each generates an RSA keypair in the browser), then
send messages between them. Open `/docs` for the API.

### Web app — production stack (Docker + PostgreSQL)
```bash
cp .env.example .env        # set a real POSTGRES_PASSWORD
docker compose up --build   # app + Postgres, migrations run on startup
# open http://127.0.0.1:8000  (health: /health)
```
The data layer is **SQLAlchemy**, so the same code runs on SQLite locally and
PostgreSQL in production, selected purely by `DATABASE_URL`. Schema changes are
managed with **Alembic** (`alembic upgrade head`, run automatically by the
container entrypoint). Configuration is environment-driven (see `.env.example`).
The app ships security headers (CSP, X-Frame-Options, nosniff) and a `/health`
endpoint for orchestration.

> Note: session tokens are currently in-process, so run a single worker until
> they are moved to JWT/Redis (tracked in `THREAT_MODEL.md` §7).

### Desktop app
```bash
pip install -r requirements.txt
python main.py
```

### Tests
```bash
pip install -r requirements-dev.txt
pytest
```
`tests/test_web_api.py` emulates the browser crypto in Python, so it both checks
the server contract and documents the exact scheme the JS client implements.

## Web E2E design notes

- The password never leaves the browser. PBKDF2 derives **two** keys from it
  using separate salts: an `auth_key` (sent as a login proof; the server stores
  only a further-hashed verifier) and a `wrap_key` (never sent; AES-GCM-wraps the
  PKCS8 private key at rest).
- On login the server returns the wrapped private key; the browser unwraps it in
  memory and imports it twice — once as RSA-OAEP (decrypt) and once as RSA-PSS
  (sign), because WebCrypto binds each key to a single algorithm.
- The server therefore never sees plaintext, raw passwords, or private keys.
- **Key fingerprint verification** defends against a malicious server swapping a
  recipient's public key (MITM). Each key has a SHA-256 fingerprint shown in the
  UI; the client pins keys on first use (TOFU) and warns loudly if a contact's
  fingerprint ever changes. See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the full
  analysis of what is and isn't defended.

## Project layout
```
backend/   crypto, auth, keystore, service   (desktop core)
database/  SQLite layer + row models         (desktop)
ui/        CustomTkinter desktop client
server/    FastAPI E2E API, config, SQLAlchemy store + schema
web/       Browser client (HTML/CSS + WebCrypto JS)
migrations/ Alembic database migrations
tests/     pytest suite (crypto, service, web API)
Dockerfile, docker-compose.yml   Production stack (app + PostgreSQL)
```
