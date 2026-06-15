# SecureMail — Threat Model

This document describes what SecureMail defends against, what it does **not**,
and the cryptographic reasoning behind each decision. It focuses on the
**end-to-end encrypted web deployment** (`server/` + `web/`); differences for the
desktop build are noted where relevant.

---

## 1. System overview

| Component | Runs where | Sees |
|-----------|-----------|------|
| Browser client (`web/`) | User's device | Password, private key (in memory), plaintext |
| API server (`server/`) | Host / cloud | Ciphertext blobs, public keys, a login verifier |
| SQLite store | Server disk | Same as the server |

All cryptography happens in the browser via WebCrypto. The server is a **blind
relay/store**: it never receives the password, the private key, or any plaintext.

### Cryptographic building blocks
- **Confidentiality:** AES-256-GCM (random 256-bit key + 96-bit nonce per message).
- **Key transport:** RSA-2048 OAEP (SHA-256) wraps the AES key to the recipient.
- **Authenticity & integrity:** RSA-PSS (SHA-256) signature over a length-prefixed
  binding of {sender, recipient, timestamp, nonce, ciphertext, wrapped key, hash},
  plus a SHA-256 content hash. GCM's tag and the AAD give a second integrity layer.
- **Password → keys:** PBKDF2-HMAC-SHA256 (200k iterations) derives **two** keys
  from the password using independent salts: an `auth_key` (login proof) and a
  `wrap_key` (AES-GCM-wraps the PKCS8 private key at rest).

---

## 2. Assets

1. **Message plaintext** — the primary asset.
2. **Users' private keys** — compromise breaks confidentiality and impersonation.
3. **User passwords** — derive the wrap key; compromise unlocks the private key.
4. **Authenticity** — assurance a message truly came from the named sender.
5. **Metadata** — who talks to whom and when (a weaker asset; see §6).

---

## 3. Trust boundaries

```
[ Browser / user device ]  ← TRUSTED (does all crypto, holds plaintext + keys)
            │  HTTPS (assumed)
            ▼
[ API server + database ]  ← UNTRUSTED for confidentiality/authenticity,
                              relied on only for availability + correct routing
```

The design goal: **a fully compromised server cannot read or forge messages.**

---

## 4. Adversaries

- **A1 — Network attacker:** can sniff/modify traffic between browser and server.
- **A2 — Honest-but-curious server / database thief:** reads all stored data and
  observes all requests, but follows the protocol.
- **A3 — Malicious (active) server:** may return forged data, e.g. substitute
  public keys.
- **A4 — Online password guesser:** hammers the login endpoint.
- **A5 — Other authenticated user:** tries to read or delete messages not theirs.

---

## 5. Threats and mitigations

| # | Threat | Adversary | Mitigation | Residual risk |
|---|--------|-----------|------------|---------------|
| T1 | Read message plaintext at rest/in transit | A1, A2 | E2E AES-256-GCM; server only stores ciphertext | None at the crypto layer |
| T2 | Steal private keys from the server | A2 | Private key stored AES-GCM-wrapped under a PBKDF2 key never sent to the server | Offline guessing if password is weak (T8) |
| T3 | Tamper with a stored/relayed message | A1, A2, A3 | GCM auth tag + RSA-PSS signature over bound fields → any change is detected on read | None (detected, not silently accepted) |
| T4 | Swap/replay a message between conversations | A3 | Sender, recipient, timestamp and nonce are inside both the AAD and the signature | Same-pair replay (T9) |
| T5 | Forge a message "from" someone | A3, A5 | Only the holder of the sender's private key can produce a valid PSS signature | Depends on key authenticity (T6) |
| **T6** | **Public-key substitution (MITM):** server gives Alice its own key as "Bob" | **A3** | **Fingerprint verification** — each public key has a SHA-256 fingerprint; users compare it out-of-band, and the client pins keys (TOFU) and **warns on any later change** | User must actually perform the out-of-band check |
| T7 | Read/delete another user's mail | A5 | Token-bound identity; reads restricted to recipient (or sender's Sent copy); deletes are per-user and authorization-checked | None known |
| T8 | Offline password cracking after DB theft | A2 | PBKDF2-HMAC-SHA256, 200k iterations, unique salts | Weak passwords still crackable → upgrade to Argon2 (§7) |
| T9 | Login brute force / online guessing | A4 | Desktop build: 5-attempt lockout for 5 min. **Web build currently lacks this** (§7) | Web login is brute-forceable today |
| T10 | Steal the session token | A1 | Bearer token with 1-hour expiry | No TLS in dev ⇒ token sniffable (§7); no revocation list |

---

## 6. Out of scope / known limitations

- **Metadata privacy.** The server learns sender, recipient, timestamps and
  message sizes. Hiding the social graph (mixnets, sealed sender) is out of scope.
- **Forward secrecy.** RSA key pairs are long-lived; compromising a private key
  decrypts **all** past messages to that user. A Signal-style ephemeral ECDH
  (X25519) ratchet would add forward secrecy but is not implemented.
- **Endpoint security.** A compromised browser/device (malware, XSS) defeats E2E
  entirely — it sees plaintext and keys. We rely on the browser's origin
  isolation and ship no third-party scripts.
- **Availability.** A malicious server can drop or withhold messages (denial of
  service). E2E protects confidentiality/integrity, not availability.
- **Account recovery.** Losing the password means the wrapped private key is
  unrecoverable by design (the server cannot help). No recovery flow exists.
- **Transport security.** The dev server is plain HTTP; production **must** use
  TLS. Note E2E still protects message *content* even without TLS, but the login
  `auth_key` and session token would be exposed to A1.

---

## 7. Recommended hardening (roadmap)

1. **Enforce TLS** in production (mitigates T10 and `auth_key` exposure).
2. **Web-side login lockout / rate limiting** (closes T9 for the web build).
3. **Argon2id** for password derivation (strengthens T8).
4. **Forward secrecy** via per-message X25519 ECDH (limits T2 blast radius).
5. **Signed, revocable tokens** (e.g. short-lived JWT + refresh) and a logout
   that invalidates server-side.
6. **Mandatory fingerprint verification UX** — block first send to an unverified
   contact until the user confirms the fingerprint (hardens T6).

---

## 8. Why fingerprint verification matters (T6 in depth)

E2E encryption is only as trustworthy as the **public keys** each side uses. The
server distributes public keys, so an active malicious server (A3) could hand
Alice *its own* key labelled "Bob". Alice would encrypt to the attacker, who
decrypts, optionally re-encrypts to the real Bob, and relays — a classic
man-in-the-middle. No amount of AES/RSA strength prevents this, because the
encryption is working perfectly; it's just bound to the wrong key.

**Defence implemented here:**
- Every public key has a **SHA-256 fingerprint**, shown in the UI (your own in
  the top bar; each contact's in compose and when reading their messages).
- Users compare a contact's fingerprint **out-of-band** (in person, phone, video)
  and click *Mark verified*.
- The client **pins** keys on first sight (Trust On First Use) in `localStorage`
  and raises a prominent **"KEY CHANGED — possible man-in-the-middle"** warning
  if a contact's fingerprint ever differs from the pinned one — exactly the event
  a key-substitution attack would cause.

This reduces the server's role from "trusted with your secrets" to "trusted only
to not *persistently* lie about keys without being noticed."
