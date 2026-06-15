// SecureMail E2E crypto — all of this runs in the browser via WebCrypto.
// The scheme mirrors backend/crypto.py and is pinned by tests/test_web_api.py.

const PSS_SALT_LEN = 222; // PSS.MAX_LENGTH for a 2048-bit modulus + SHA-256
const enc = new TextEncoder();

// ---------- base64 <-> bytes ----------
export function b64encode(bytes) {
  const arr = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  let s = "";
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s);
}

export function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------- length-prefixed packing (matches pack_fields in Python) ----------
function u32(n) {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}

function packFields(fields) {
  // fields: array of Uint8Array
  let total = 0;
  for (const f of fields) total += 4 + f.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const f of fields) {
    out.set(u32(f.length), off); off += 4;
    out.set(f, off); off += f.length;
  }
  return out;
}

export function buildAad(sender, recipient, createdAt) {
  return packFields([
    enc.encode("securemail-aad-v1"),
    enc.encode(sender),
    enc.encode(recipient),
    enc.encode(createdAt),
  ]);
}

export function buildDataToSign(sender, recipient, createdAt, nonce, ciphertext, encSymKey, msgHash) {
  return packFields([
    enc.encode("securemail-sign-v2"),
    enc.encode(sender),
    enc.encode(recipient),
    enc.encode(createdAt),
    nonce, ciphertext, encSymKey, msgHash,
  ]);
}

// ---------- Public-key fingerprint (MITM defence) ----------
// SHA-256 over the SPKI bytes. Two users compare this out-of-band to confirm
// the server handed them the *real* key and not an attacker's substitute.
export async function fingerprintHex(spkiBytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spkiBytes));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function formatFingerprint(hex) {
  // Groups of 4 for readable verbal comparison.
  return hex.toUpperCase().match(/.{1,4}/g).join(" ");
}

// ---------- PBKDF2 ----------
async function deriveBits(password, salt, iterations, lengthBytes) {
  const baseKey = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey, lengthBytes * 8
  );
  return new Uint8Array(bits);
}

export async function deriveAuthKey(password, salt, iterations) {
  return deriveBits(password, salt, iterations, 32);
}

async function deriveWrapKey(password, salt, iterations) {
  const raw = await deriveBits(password, salt, iterations, 32);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

// ---------- RSA key handling ----------
// A single RSA key must be imported separately for OAEP (encrypt/decrypt) and
// PSS (sign/verify) because WebCrypto ties each CryptoKey to one algorithm.
async function importPublic(spkiBytes, algo, usages) {
  return crypto.subtle.importKey("spki", spkiBytes, algo, false, usages);
}
async function importPrivate(pkcs8Bytes, algo, usages) {
  return crypto.subtle.importKey("pkcs8", pkcs8Bytes, algo, false, usages);
}

const OAEP = { name: "RSA-OAEP", hash: "SHA-256" };
const PSS_IMPORT = { name: "RSA-PSS", hash: "SHA-256" };

export async function importRecipientEncryptKey(spkiBytes) {
  return importPublic(spkiBytes, OAEP, ["encrypt"]);
}
export async function importSenderVerifyKey(spkiBytes) {
  return importPublic(spkiBytes, PSS_IMPORT, ["verify"]);
}

// Returns { decryptKey, signKey } from raw PKCS8 bytes held in memory.
export async function importPrivateKeyPair(pkcs8Bytes) {
  const decryptKey = await importPrivate(pkcs8Bytes, OAEP, ["decrypt"]);
  const signKey = await importPrivate(pkcs8Bytes, PSS_IMPORT, ["sign"]);
  return { decryptKey, signKey };
}

// ---------- Registration: generate identity ----------
export async function generateIdentity(password) {
  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["encrypt", "decrypt"]
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));

  const saltAuth = crypto.getRandomValues(new Uint8Array(16));
  const saltWrap = crypto.getRandomValues(new Uint8Array(16));
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const iterations = 200000;

  const authKey = await deriveAuthKey(password, saltAuth, iterations);
  const wrapKey = await deriveWrapKey(password, saltWrap, iterations);
  const wrappedPriv = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv }, wrapKey, pkcs8)
  );

  return {
    public_key: b64encode(spki),
    wrapped_priv: b64encode(wrappedPriv),
    wrap_iv: b64encode(wrapIv),
    salt_auth: b64encode(saltAuth),
    salt_wrap: b64encode(saltWrap),
    auth_iter: iterations,
    wrap_iter: iterations,
    auth_key: b64encode(authKey),
  };
}

// ---------- Login: unwrap private key ----------
export async function unwrapPrivateKey(password, loginResp) {
  const wrapKey = await deriveWrapKey(
    password, b64decode(loginResp.salt_wrap), loginResp.wrap_iter
  );
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(loginResp.wrap_iv) },
    wrapKey, b64decode(loginResp.wrapped_priv)
  );
  return importPrivateKeyPair(new Uint8Array(pkcs8));
}

// ---------- Send: encrypt + sign ----------
// senderSpki lets us also wrap the AES key to the sender, enabling a Sent box.
export async function encryptMessage(senderName, recipientName, recipientSpki, senderSpki, signKey, plaintext, createdAt) {
  const pt = enc.encode(plaintext);
  const aad = buildAad(senderName, recipientName, createdAt);

  const aesRaw = crypto.getRandomValues(new Uint8Array(32));
  const aesKey = await crypto.subtle.importKey("raw", aesRaw, { name: "AES-GCM" }, false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aesKey, pt)
  );

  const recipientKey = await importRecipientEncryptKey(recipientSpki);
  const encSymKey = new Uint8Array(await crypto.subtle.encrypt(OAEP, recipientKey, aesRaw));

  const senderKey = await importRecipientEncryptKey(senderSpki);
  const encSymKeySender = new Uint8Array(await crypto.subtle.encrypt(OAEP, senderKey, aesRaw));

  const msgHash = new Uint8Array(await crypto.subtle.digest("SHA-256", pt));
  const dataToSign = buildDataToSign(senderName, recipientName, createdAt, nonce, ciphertext, encSymKey, msgHash);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "RSA-PSS", saltLength: PSS_SALT_LEN }, signKey, dataToSign)
  );

  return {
    recipient: recipientName,
    enc_sym_key: b64encode(encSymKey),
    enc_sym_key_sender: b64encode(encSymKeySender),
    nonce: b64encode(nonce),
    ciphertext: b64encode(ciphertext),
    msg_hash: b64encode(msgHash),
    signature: b64encode(signature),
    created_at: createdAt,
  };
}

// ---------- Read: decrypt + verify ----------
// Works for both the recipient and the sender (Sent box) — the message carries
// a viewer_role telling us which wrapped AES key the holder can open.
export async function decryptMessage(decryptKey, msg) {
  const useSenderKey = msg.viewer_role === "sender";
  const encSymKey = b64decode(msg.enc_sym_key); // recipient's copy (also what was signed)
  const encSymKeyToOpen = useSenderKey ? b64decode(msg.enc_sym_key_sender) : encSymKey;
  const nonce = b64decode(msg.nonce);
  const ciphertext = b64decode(msg.ciphertext);
  const msgHash = b64decode(msg.msg_hash);
  const signature = b64decode(msg.signature);

  const aesRaw = new Uint8Array(await crypto.subtle.decrypt(OAEP, decryptKey, encSymKeyToOpen));
  const aesKey = await crypto.subtle.importKey("raw", aesRaw, { name: "AES-GCM" }, false, ["decrypt"]);
  const aad = buildAad(msg.sender, msg.recipient, msg.created_at);

  let pt;
  try {
    pt = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aesKey, ciphertext)
    );
  } catch (e) {
    throw new Error("Decryption failed — message authentication (AES-GCM) invalid.");
  }

  const computedHash = new Uint8Array(await crypto.subtle.digest("SHA-256", pt));
  const hashOk = computedHash.length === msgHash.length &&
    computedHash.every((v, i) => v === msgHash[i]);

  const verifyKey = await importSenderVerifyKey(b64decode(msg.sender_public_key));
  const dataToSign = buildDataToSign(msg.sender, msg.recipient, msg.created_at, nonce, ciphertext, encSymKey, msgHash);
  const sigOk = await crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: PSS_SALT_LEN }, verifyKey, signature, dataToSign
  );

  return { plaintext: new TextDecoder().decode(pt), sigOk, hashOk };
}
