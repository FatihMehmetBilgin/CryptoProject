// SecureMail E2E — UI controller + API client.
import {
  b64decode, deriveAuthKey, b64encode,
  generateIdentity, unwrapPrivateKey, encryptMessage, decryptMessage,
  fingerprintHex, formatFingerprint,
} from "./crypto.js";

const API = ""; // same origin

const state = {
  token: null,
  username: null,
  publicKey: null,   // own SPKI bytes (to wrap Sent copies)
  decryptKey: null,
  signKey: null,
  mode: "inbox",     // "inbox" | "sent"
  rows: [],          // cached {id, party, created_at} for client-side filtering
  openMsgId: null,
  pubkeyCache: {},   // username -> SPKI bytes
};

// ---------- trust store (TOFU key pinning, per logged-in user) ----------
function trustKey() { return `securemail.trust.${state.username}`; }
function trustAll() {
  try { return JSON.parse(localStorage.getItem(trustKey())) || {}; } catch { return {}; }
}
function trustSave(map) { localStorage.setItem(trustKey(), JSON.stringify(map)); }
function trustGet(name) { return trustAll()[name] || null; }
function trustSet(name, fp, verified) {
  const m = trustAll(); m[name] = { fp, verified }; trustSave(m);
}

async function getPublicKey(name) {
  if (!state.pubkeyCache[name]) {
    const { public_key } = await api(`/api/users/${encodeURIComponent(name)}/public-key`, { auth: true });
    state.pubkeyCache[name] = b64decode(public_key);
  }
  return state.pubkeyCache[name];
}

// Render a contact's key-verification widget into `container`.
function renderTrust(container, name, hexFp, onChange) {
  const stored = trustGet(name);
  const changed = stored && stored.fp !== hexFp;
  const verified = stored && stored.verified && !changed;

  // TOFU: remember a key the first time we see it so later swaps are detected.
  if (!stored) trustSet(name, hexFp, false);

  let cls, label;
  if (changed) { cls = "bad"; label = `⚠ ${name}: KEY CHANGED — possible man-in-the-middle!`; }
  else if (verified) { cls = "ok"; label = `✔ ${name}: verified contact`; }
  else { cls = "warn"; label = `● ${name}: unverified — compare this fingerprint out-of-band`; }

  container.className = `trust-row ${cls}`;
  container.innerHTML =
    `<div class="trust-label">${escapeHtml(label)}</div>` +
    `<code class="fp">${formatFingerprint(hexFp)}</code>` +
    `<div class="trust-actions"></div>`;

  const acts = container.querySelector(".trust-actions");
  if (changed) {
    const b = document.createElement("button");
    b.className = "btn btn-small";
    b.textContent = "Accept new key";
    b.onclick = () => { trustSet(name, hexFp, false); onChange && onChange(); };
    acts.appendChild(b);
  } else if (!verified) {
    const b = document.createElement("button");
    b.className = "btn btn-small";
    b.textContent = "Mark verified";
    b.onclick = () => { trustSet(name, hexFp, true); onChange && onChange(); };
    acts.appendChild(b);
  }
}

// ---------- tiny DOM helpers ----------
const $ = (id) => document.getElementById(id);
function show(view) {
  $("view-auth").classList.toggle("hidden", view !== "auth");
  $("view-main").classList.toggle("hidden", view !== "main");
}
function toast(msg, kind = "info") {
  const t = $("toast");
  t.textContent = msg;
  t.className = `toast ${kind} show`;
  setTimeout(() => t.classList.remove("show"), 3500);
}

// ---------- API ----------
async function api(path, { method = "GET", body = null, auth = false } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (auth) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(API + path, {
    method, headers, body: body ? JSON.stringify(body) : null,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch {}
    throw new Error(detail);
  }
  return res.status === 204 ? null : res.json();
}

// ---------- Auth actions ----------
async function doRegister() {
  const username = $("auth-user").value.trim();
  const password = $("auth-pass").value;
  if (!username || !password) return toast("Username and password required.", "error");
  setBusy(true, "Generating keys…");
  try {
    const payload = await generateIdentity(password);
    payload.username = username;
    await api("/api/register", { method: "POST", body: payload });
    toast("Registered! You can now log in.", "success");
  } catch (e) {
    toast(e.message, "error");
  } finally {
    setBusy(false);
  }
}

async function doLogin() {
  const username = $("auth-user").value.trim();
  const password = $("auth-pass").value;
  if (!username || !password) return toast("Username and password required.", "error");
  setBusy(true, "Logging in…");
  try {
    const params = await api(`/api/login-params/${encodeURIComponent(username)}`);
    const authKey = await deriveAuthKey(password, b64decode(params.salt_auth), params.auth_iter);
    const resp = await api("/api/login", {
      method: "POST",
      body: { username, auth_key: b64encode(authKey) },
    });
    const keys = await unwrapPrivateKey(password, resp);
    state.token = resp.token;
    state.username = resp.username;
    state.publicKey = b64decode(resp.public_key);
    state.decryptKey = keys.decryptKey;
    state.signKey = keys.signKey;

    $("whoami").textContent = state.username;
    const myFp = await fingerprintHex(state.publicKey);
    const myFpEl = $("myfp");
    myFpEl.textContent = "🔑 " + formatFingerprint(myFp);
    myFpEl.title = `Your fingerprint (click to copy):\n${formatFingerprint(myFp)}`;
    myFpEl.onclick = () => {
      navigator.clipboard?.writeText(formatFingerprint(myFp));
      toast("Your fingerprint copied to clipboard.", "success");
    };

    show("main");
    switchTab("inbox");
    await refreshRecipients();
  } catch (e) {
    toast(e.message, "error");
  } finally {
    setBusy(false);
  }
}

function doLogout() {
  Object.assign(state, {
    token: null, username: null, publicKey: null,
    decryptKey: null, signKey: null, rows: [], openMsgId: null, pubkeyCache: {},
  });
  $("auth-pass").value = "";
  $("inbox-body").innerHTML = "";
  $("recipient-keys").innerHTML = "";
  $("myfp").textContent = "";
  show("auth");
}

// ---------- Mailbox (Inbox / Sent) ----------
function switchTab(mode) {
  state.mode = mode;
  $("tab-inbox").classList.toggle("active", mode === "inbox");
  $("tab-sent").classList.toggle("active", mode === "sent");
  $("col-party").textContent = mode === "inbox" ? "Sender" : "Recipient";
  refreshMailbox();
}

async function refreshMailbox() {
  const path = state.mode === "inbox" ? "/api/messages" : "/api/sent";
  const rows = await api(path, { auth: true });
  // Normalise: inbox rows have .sender, sent rows have .party.
  state.rows = rows.map((m) => ({
    id: m.id,
    party: state.mode === "inbox" ? m.sender : m.party,
    created_at: m.created_at,
  }));
  renderRows();
}

function renderRows() {
  const term = $("search").value.trim().toLowerCase();
  const tbody = $("inbox-body");
  tbody.innerHTML = "";
  const rows = term
    ? state.rows.filter((r) =>
        r.party.toLowerCase().includes(term) || r.created_at.toLowerCase().includes(term))
    : state.rows;

  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No messages.</td></tr>`;
    return;
  }
  for (const m of rows) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td>${m.id}</td><td>${escapeHtml(m.party)}</td><td>${escapeHtml(m.created_at)}</td>` +
      `<td class="row-del" title="Delete">🗑</td>`;
    tr.querySelector(".row-del").onclick = (e) => { e.stopPropagation(); deleteMessage(m.id); };
    tr.onclick = () => openMessage(m.id);
    tbody.appendChild(tr);
  }
}

async function refreshRecipients() {
  const users = await api("/api/users", { auth: true });
  const sel = $("compose-to");
  sel.innerHTML = "";
  for (const u of users) {
    const opt = document.createElement("option");
    opt.value = opt.textContent = u;
    sel.appendChild(opt);
  }
  $("recipient-keys").innerHTML = "";
}

// Show fingerprint + verification state for each selected recipient.
async function renderRecipientKeys() {
  const names = [...$("compose-to").selectedOptions].map((o) => o.value);
  const box = $("recipient-keys");
  box.innerHTML = "";
  for (const name of names) {
    const row = document.createElement("div");
    box.appendChild(row);
    try {
      const fp = await fingerprintHex(await getPublicKey(name));
      renderTrust(row, name, fp, renderRecipientKeys);
    } catch (e) {
      row.className = "trust-row bad";
      row.textContent = `${name}: could not load key`;
    }
  }
}

// ---------- Read ----------
async function openMessage(id) {
  try {
    const msg = await api(`/api/messages/${id}`, { auth: true });
    const { plaintext, sigOk, hashOk } = await decryptMessage(state.decryptKey, msg);
    state.openMsgId = id;
    const other = msg.viewer_role === "sender"
      ? `<div><b>To:</b> ${escapeHtml(msg.recipient)}</div>`
      : `<div><b>From:</b> ${escapeHtml(msg.sender)}</div>`;
    $("modal-title").textContent = `Message #${id}`;
    $("modal-meta").innerHTML =
      other +
      `<div><b>At:</b> ${escapeHtml(msg.created_at)}</div>` +
      `<div class="badges">` +
      `<span class="badge ${sigOk ? "ok" : "bad"}">${sigOk ? "✔ Signature valid" : "✘ Signature INVALID"}</span>` +
      `<span class="badge ${hashOk ? "ok" : "bad"}">${hashOk ? "✔ Hash match" : "✘ Hash mismatch"}</span>` +
      `</div>`;
    $("modal-body").textContent = plaintext;

    // Key verification: in Inbox verify the sender; in Sent verify the recipient.
    const trustEl = $("modal-trust");
    trustEl.className = "trust";
    trustEl.innerHTML = "";
    const inner = document.createElement("div");
    trustEl.appendChild(inner);
    try {
      if (msg.viewer_role === "sender") {
        const fp = await fingerprintHex(await getPublicKey(msg.recipient));
        renderTrust(inner, msg.recipient, fp, () => openMessage(id));
      } else {
        const fp = await fingerprintHex(b64decode(msg.sender_public_key));
        renderTrust(inner, msg.sender, fp, () => openMessage(id));
      }
    } catch { /* trust widget is best-effort */ }

    $("modal").classList.add("show");
  } catch (e) {
    toast(e.message, "error");
  }
}

// ---------- Send (multi-recipient) ----------
async function doSend() {
  const recipients = [...$("compose-to").selectedOptions].map((o) => o.value);
  const text = $("compose-body").value.trim();
  if (!recipients.length) return toast("Pick at least one recipient.", "error");
  if (!text) return toast("Message is empty.", "error");
  setBusy(true, "Encrypting…");
  let ok = 0;
  try {
    const createdAt = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    for (const recipient of recipients) {
      try {
        const recipientSpki = await getPublicKey(recipient);
        const payload = await encryptMessage(
          state.username, recipient, recipientSpki,
          state.publicKey, state.signKey, text, createdAt
        );
        await api("/api/messages", { method: "POST", body: payload, auth: true });
        ok++;
      } catch (e) {
        toast(`Failed for ${recipient}: ${e.message}`, "error");
      }
    }
    if (ok) {
      toast(`Sent to ${ok} recipient${ok > 1 ? "s" : ""}.`, "success");
      $("compose-body").value = "";
      if (state.mode === "sent") refreshMailbox();
    }
  } finally {
    setBusy(false);
  }
}

// ---------- Delete ----------
async function deleteMessage(id) {
  try {
    await api(`/api/messages/${id}`, { method: "DELETE", auth: true });
    if (state.openMsgId === id) $("modal").classList.remove("show");
    toast(`Deleted message #${id}.`, "success");
    refreshMailbox();
  } catch (e) {
    toast(e.message, "error");
  }
}

// ---------- misc ----------
function setBusy(on, label = "") {
  $("busy").textContent = label;
  $("busy").classList.toggle("show", on);
  document.querySelectorAll("button").forEach((b) => (b.disabled = on));
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------- wire up ----------
window.addEventListener("DOMContentLoaded", () => {
  $("btn-login").onclick = doLogin;
  $("btn-register").onclick = doRegister;
  $("btn-logout").onclick = doLogout;
  $("btn-send").onclick = doSend;
  $("btn-refresh").onclick = refreshMailbox;
  $("tab-inbox").onclick = () => switchTab("inbox");
  $("tab-sent").onclick = () => switchTab("sent");
  $("compose-to").onchange = renderRecipientKeys;
  $("search").oninput = renderRows;
  $("modal-close").onclick = () => $("modal").classList.remove("show");
  $("modal-delete").onclick = () => { if (state.openMsgId) deleteMessage(state.openMsgId); };
  $("auth-pass").addEventListener("keydown", (e) => { if (e.key === "Enter") doLogin(); });
  show("auth");
});
