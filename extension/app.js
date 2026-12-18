"use strict";

const META_KEY = "meta";
const RECORD_PREFIX = "r-";
const PBKDF2_ITERATIONS = 600000;
const AUTO_LOCK_MS = 15 * 60 * 1000;
const CHECK_VALUE = "link-cabinet-v1";
const ALL_FOLDER = "__all__";
const UNFILED_FOLDER = "__unfiled__";
const isAndroid = /Android/i.test(navigator.userAgent);

const state = {
  meta: null,
  key: null,
  records: new Map(),
  deviceId: null,
  privateAllowed: false,
  selectedFolder: ALL_FOLDER,
  query: "",
  editingId: null,
  lockTimer: null,
  changingPassphrase: false,
};

const els = Object.fromEntries([
  "setupView", "lockView", "vaultView", "setupForm", "setupPassphrase", "setupConfirm",
  "setupError", "restoreFile", "unlockForm", "unlockPassphrase", "unlockError",
  "lockButton", "searchInput", "addLinkButton", "addFolderButton", "backupButton",
  "desktopNotice", "folderNav", "folderTitle", "resultCount", "resultList",
  "emptyState", "editorDialog", "editorForm", "editorTitle", "editTitle", "editUrl",
  "editFolder", "editorError", "editorCancel", "folderDialog", "folderForm",
  "folderName", "folderError", "folderCancel", "toast", "changePassphraseButton",
  "passphraseDialog", "passphraseForm", "currentPassphrase", "newPassphrase",
  "newPassphraseConfirm", "passphraseError", "passphraseCancel"
].map(id => [id, document.getElementById(id)]));

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(text) {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

function randomHex(nBytes = 16) {
  return Array.from(randomBytes(nBytes), b => b.toString(16).padStart(2, "0")).join("");
}

function nowRevision(old) {
  return Math.max(Date.now(), old ? Number(old.updatedAt || 0) + 1 : 0);
}

function newer(a, b) {
  if (!b) return true;
  if (a.updatedAt !== b.updatedAt) return a.updatedAt > b.updatedAt;
  return String(a.nonce || "") > String(b.nonce || "");
}

async function deriveKey(passphrase, salt, iterations) {
  const base = await crypto.subtle.importKey(
    "raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptJson(value, key) {
  const iv = randomBytes(12);
  const plain = enc.encode(JSON.stringify(value));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  return { iv: b64(iv), data: b64(cipher) };
}

async function decryptJson(envelope, key) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(envelope.iv) },
    key,
    unb64(envelope.data)
  );
  return JSON.parse(dec.decode(plain));
}

async function makeCheck(key) {
  return encryptJson({ check: CHECK_VALUE }, key);
}

async function verifyKey(key, envelope) {
  const value = await decryptJson(envelope, key);
  return value && value.check === CHECK_VALUE;
}

async function getDeviceId() {
  let { deviceId } = await browser.storage.local.get("deviceId");
  if (!deviceId) {
    deviceId = randomHex(12);
    await browser.storage.local.set({ deviceId });
  }
  return deviceId;
}

async function getAllSync() {
  return browser.storage.sync.get(null);
}

function recordKey(id) {
  return RECORD_PREFIX + id;
}

function isHttpUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function validRecord(r) {
  return r && typeof r.id === "string" && (r.kind === "bookmark" || r.kind === "folder");
}

async function importRecordsFromSync(all, key) {
  const next = new Map();
  for (const [syncKey, envelope] of Object.entries(all)) {
    if (!syncKey.startsWith(RECORD_PREFIX)) continue;
    if (!envelope || typeof envelope.iv !== "string" || typeof envelope.data !== "string") continue;
    try {
      const rec = await decryptJson(envelope, key);
      if (!validRecord(rec)) continue;
      const id = syncKey.slice(RECORD_PREFIX.length);
      if (rec.id !== id) continue;
      const old = next.get(id);
      if (newer(rec, old)) next.set(id, rec);
    } catch (err) {
      console.warn("Skipping unreadable record", syncKey, err);
    }
  }
  return next;
}

async function persistRecord(record) {
  const old = state.records.get(record.id);
  const stamped = {
    ...record,
    updatedAt: nowRevision(old),
    nonce: randomHex(8),
    deviceId: state.deviceId,
  };
  const envelope = await encryptJson(stamped, state.key);
  await browser.storage.sync.set({ [recordKey(record.id)]: envelope });
  state.records.set(stamped.id, stamped);
  return stamped;
}

async function deleteRecord(id) {
  const old = state.records.get(id);
  if (!old) return;
  await persistRecord({ ...old, deleted: true });
}

function resetLockTimer() {
  if (state.lockTimer) clearTimeout(state.lockTimer);
  if (!state.key) return;
  state.lockTimer = setTimeout(() => {
    lock("Locked after inactivity.");
  }, AUTO_LOCK_MS);
}

function lock(message = "") {
  state.key = null;
  state.records = new Map();
  state.query = "";
  state.selectedFolder = ALL_FOLDER;
  if (state.lockTimer) clearTimeout(state.lockTimer);
  state.lockTimer = null;
  els.vaultView.hidden = true;
  els.lockButton.hidden = true;
  els.lockView.hidden = false;
  els.setupView.hidden = true;
  els.unlockPassphrase.value = "";
  els.unlockError.textContent = "";
  if (message) showToast(message);
}

function setViewForMeta(meta) {
  els.vaultView.hidden = true;
  els.lockButton.hidden = true;
  els.lockView.hidden = !meta;
  els.setupView.hidden = !!meta;
}

function showToast(message) {
  els.toast.textContent = message;
  els.toast.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => { els.toast.hidden = true; }, 2800);
}

function activeRecords() {
  return [...state.records.values()].filter(r => !r.deleted);
}

function folders() {
  return activeRecords().filter(r => r.kind === "folder").sort((a, b) => a.title.localeCompare(b.title));
}

function bookmarks() {
  return activeRecords().filter(r => r.kind === "bookmark");
}

function effectiveFolderId(bookmark) {
  const parent = bookmark.parentId ? state.records.get(bookmark.parentId) : null;
  return parent && !parent.deleted && parent.kind === "folder" ? parent.id : UNFILED_FOLDER;
}

function folderName(id) {
  if (!id || id === UNFILED_FOLDER) return "Unfiled";
  return state.records.get(id)?.title || "Unfiled";
}

function folderPath(id) {
  const names = [];
  const seen = new Set();
  let cur = id;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const f = state.records.get(cur);
    if (!f || f.deleted) break;
    names.unshift(f.title || "Untitled folder");
    cur = f.parentId || null;
  }
  return names.join(" / ") || "Unfiled";
}

function searchMatch(b, terms) {
  if (!terms.length) return true;
  const text = `${b.title || ""} ${b.url || ""} ${folderPath(b.parentId)}`.toLocaleLowerCase();
  return terms.every(t => text.includes(t));
}

function renderFolders() {
  els.folderNav.replaceChildren();
  const all = bookmarks().length;
  const unfiledCount = bookmarks().filter(b => effectiveFolderId(b) === UNFILED_FOLDER).length;
  const add = (id, label, count) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "button folder-button" + (state.selectedFolder === id ? " active" : "");
    const name = document.createElement("span");
    name.textContent = label;
    const badge = document.createElement("span");
    badge.textContent = String(count);
    badge.className = "muted";
    btn.append(name, badge);
    btn.addEventListener("click", () => {
      state.selectedFolder = id;
      state.query = "";
      els.searchInput.value = "";
      render();
    });
    els.folderNav.append(btn);
  };
  add(ALL_FOLDER, "All links", all);
  add(UNFILED_FOLDER, "Unfiled", unfiledCount);
  for (const f of folders()) {
    const count = bookmarks().filter(b => b.parentId === f.id).length;
    add(f.id, f.title || "Untitled folder", count);
  }
}

function renderResults() {
  const terms = state.query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  let items = bookmarks();
  if (!terms.length) {
    if (state.selectedFolder === UNFILED_FOLDER) {
      items = items.filter(b => effectiveFolderId(b) === UNFILED_FOLDER);
    } else if (state.selectedFolder !== ALL_FOLDER) {
      items = items.filter(b => b.parentId === state.selectedFolder);
    }
  }
  items = items.filter(b => searchMatch(b, terms)).sort((a, b) => (a.title || "").localeCompare(b.title || ""));

  if (terms.length) els.folderTitle.textContent = `Search: ${state.query}`;
  else if (state.selectedFolder === ALL_FOLDER) els.folderTitle.textContent = "All links";
  else if (state.selectedFolder === UNFILED_FOLDER) els.folderTitle.textContent = "Unfiled";
  else els.folderTitle.textContent = folderName(state.selectedFolder);
  els.resultCount.textContent = `${items.length} ${items.length === 1 ? "link" : "links"}`;
  els.emptyState.hidden = items.length !== 0;
  els.resultList.replaceChildren();

  for (const b of items) {
    const card = document.createElement("article");
    card.className = "card";
    const head = document.createElement("div");
    head.className = "card-head";
    const title = document.createElement("h3");
    title.className = "card-title";
    title.textContent = b.title || b.url || "Untitled";
    head.append(title);
    const host = document.createElement("div");
    host.className = "card-host";
    try { host.textContent = new URL(b.url).hostname; } catch { host.textContent = "Invalid address"; }
    const actions = document.createElement("div");
    actions.className = "card-actions";

    const primary = document.createElement("button");
    primary.type = "button";
    primary.className = "button primary";
    if (!isAndroid && state.privateAllowed) {
      primary.textContent = "Open privately";
      primary.addEventListener("click", () => openPrivately(b));
    } else {
      primary.textContent = "Copy link";
      primary.addEventListener("click", () => copyLink(b));
    }
    actions.append(primary);

    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "button";
    edit.textContent = "Edit";
    edit.addEventListener("click", () => openEditor(b));
    actions.append(edit);

    const del = document.createElement("button");
    del.type = "button";
    del.className = "button danger";
    del.textContent = "Delete";
    del.addEventListener("click", async () => {
      if (!confirm(`Delete “${b.title || b.url}” from the collection?`)) return;
      try {
        await deleteRecord(b.id);
        render();
      } catch (err) {
        showToast(`Could not delete: ${err.message}`);
      }
    });
    actions.append(del);

    card.append(head, host, actions);
    els.resultList.append(card);
  }
}

function render() {
  renderFolders();
  renderResults();
}

async function copyLink(bookmark) {
  try {
    if (!isHttpUrl(bookmark.url)) throw new Error("Only http and https addresses can be opened.");
    await navigator.clipboard.writeText(bookmark.url);
    showToast("Copied. Open a private tab and paste the address.");
  } catch (err) {
    showToast(`Could not copy: ${err.message}`);
  }
}

async function openPrivately(bookmark) {
  try {
    if (!isHttpUrl(bookmark.url)) throw new Error("Only http and https addresses can be opened.");
    if (!browser.windows?.create) throw new Error("Private windows are unavailable on this platform.");
    await browser.windows.create({ incognito: true, url: bookmark.url, focused: true });
  } catch (err) {
    showToast(`Private window could not open: ${err.message}`);
  }
}

function openEditor(bookmark = null) {
  state.editingId = bookmark?.id || null;
  els.editorTitle.textContent = bookmark ? "Edit link" : "Add link";
  els.editTitle.value = bookmark?.title || "";
  els.editUrl.value = bookmark?.url || "";
  els.editFolder.replaceChildren();
  const unfiled = document.createElement("option");
  unfiled.value = "";
  unfiled.textContent = "Unfiled";
  els.editFolder.append(unfiled);
  for (const f of folders()) {
    const opt = document.createElement("option");
    opt.value = f.id;
    opt.textContent = f.title || "Untitled folder";
    els.editFolder.append(opt);
  }
  if (bookmark?.parentId && state.records.has(bookmark.parentId)) els.editFolder.value = bookmark.parentId;
  else if (state.selectedFolder !== ALL_FOLDER && state.selectedFolder !== UNFILED_FOLDER) els.editFolder.value = state.selectedFolder;
  els.editorError.textContent = "";
  els.editorDialog.showModal();
}

async function saveEditor() {
  const title = els.editTitle.value.trim();
  const url = els.editUrl.value.trim();
  const parentId = els.editFolder.value || null;
  els.editorError.textContent = "";
  if (!isHttpUrl(url)) {
    els.editorError.textContent = "Enter a complete http:// or https:// address.";
    return;
  }
  try {
    if (state.editingId) {
      const old = state.records.get(state.editingId);
      await persistRecord({ ...old, title: title || url, url, parentId });
    } else {
      await persistRecord({
        id: randomHex(16), kind: "bookmark", title: title || url, url, parentId,
        createdBy: state.deviceId,
      });
    }
    els.editorDialog.close();
    render();
  } catch (err) {
    els.editorError.textContent = `Could not save: ${err.message}`;
  }
}

async function createFolder() {
  const title = els.folderName.value.trim();
  els.folderError.textContent = "";
  if (!title) return;
  try {
    const id = randomHex(16);
    await persistRecord({ id, kind: "folder", title, parentId: null, createdBy: state.deviceId });
    els.folderDialog.close();
    els.folderName.value = "";
    state.selectedFolder = id;
    render();
  } catch (err) {
    els.folderError.textContent = `Could not create folder: ${err.message}`;
  }
}

async function backup() {
  try {
    const data = await getAllSync();
    const payload = {
      format: "link-cabinet-encrypted-backup",
      version: 1,
      exportedAt: new Date().toISOString(),
      data,
    };
    const blob = new Blob([JSON.stringify(payload)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `link-cabinet-backup-${new Date().toISOString().slice(0,10)}.json`;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("Encrypted backup saved.");
  } catch (err) {
    showToast(`Backup failed: ${err.message}`);
  }
}

async function setupVault(passphrase) {
  if (passphrase.length < 12) throw new Error("Use a passphrase of at least 12 characters.");
  const salt = randomBytes(16);
  const key = await deriveKey(passphrase, salt, PBKDF2_ITERATIONS);
  const meta = {
    schema: 1,
    vaultId: randomHex(16),
    salt: b64(salt),
    iterations: PBKDF2_ITERATIONS,
    verifier: await makeCheck(key),
    createdAt: Date.now(),
  };
  await browser.storage.sync.set({ [META_KEY]: meta });
  state.meta = meta;
  state.key = key;
  state.records = new Map();
  await enterVault();
}

async function unlockVault(passphrase) {
  const key = await deriveKey(passphrase, unb64(state.meta.salt), state.meta.iterations);
  let ok = false;
  try { ok = await verifyKey(key, state.meta.verifier); } catch { ok = false; }
  if (!ok) throw new Error("Incorrect passphrase.");
  state.key = key;
  state.records = await importRecordsFromSync(await getAllSync(), key);
  await enterVault();
}

async function enterVault() {
  if (!isAndroid) {
    try { state.privateAllowed = await browser.extension.isAllowedIncognitoAccess(); }
    catch { state.privateAllowed = false; }
  } else {
    state.privateAllowed = false;
  }
  els.desktopNotice.hidden = isAndroid || state.privateAllowed;
  if (!els.desktopNotice.hidden) {
    els.desktopNotice.textContent = "Desktop private-window access is off. Links are copied instead. Enable “Allow in Private Browsing” for Link Cabinet in Add-ons and themes to open them directly.";
  }
  els.setupView.hidden = true;
  els.lockView.hidden = true;
  els.vaultView.hidden = false;
  els.lockButton.hidden = false;
  els.searchInput.value = "";
  state.query = "";
  state.selectedFolder = ALL_FOLDER;
  resetLockTimer();
  render();
}

async function restoreEncryptedBackup(file, passphrase) {
  const parsed = JSON.parse(await file.text());
  if (parsed?.format !== "link-cabinet-encrypted-backup" || !parsed.data?.[META_KEY]) {
    throw new Error("This is not a Link Cabinet encrypted backup.");
  }
  const meta = parsed.data[META_KEY];
  const key = await deriveKey(passphrase, unb64(meta.salt), meta.iterations);
  if (!(await verifyKey(key, meta.verifier))) throw new Error("The passphrase does not unlock this backup.");
  const current = await getAllSync();
  if (Object.keys(current).length) await browser.storage.sync.clear();
  await browser.storage.sync.set(parsed.data);
  state.meta = meta;
  state.key = key;
  state.records = await importRecordsFromSync(await getAllSync(), key);
  await enterVault();
  showToast("Encrypted backup restored.");
}

async function decryptAllRecordsStrict(all, key) {
  const records = new Map();
  for (const [syncKey, envelope] of Object.entries(all)) {
    if (!syncKey.startsWith(RECORD_PREFIX)) continue;
    if (!envelope || typeof envelope.iv !== "string" || typeof envelope.data !== "string") {
      throw new Error("A synced record is malformed. No changes were made.");
    }
    let rec;
    try {
      rec = await decryptJson(envelope, key);
    } catch {
      throw new Error("The current passphrase could not decrypt all synced records. No changes were made.");
    }
    const id = syncKey.slice(RECORD_PREFIX.length);
    if (!validRecord(rec) || rec.id !== id) {
      throw new Error("A synced record is invalid. No changes were made.");
    }
    const old = records.get(id);
    if (newer(rec, old)) records.set(id, rec);
  }
  return records;
}

async function changePassphrase(currentPassphrase, newPassphrase) {
  if (newPassphrase.length < 12) throw new Error("Use a new passphrase of at least 12 characters.");
  if (currentPassphrase === newPassphrase) throw new Error("Choose a new passphrase that differs from the current one.");

  let verified = false;
  try {
    const currentKey = await deriveKey(currentPassphrase, unb64(state.meta.salt), state.meta.iterations);
    verified = await verifyKey(currentKey, state.meta.verifier);
  } catch {
    verified = false;
  }
  if (!verified) throw new Error("The current passphrase is incorrect.");

  const all = await getAllSync();
  const records = await decryptAllRecordsStrict(all, state.key);
  const salt = randomBytes(16);
  const newKey = await deriveKey(newPassphrase, salt, PBKDF2_ITERATIONS);
  const updates = {};
  for (const [id, rec] of records) {
    updates[recordKey(id)] = await encryptJson(rec, newKey);
  }
  const newMeta = {
    ...state.meta,
    salt: b64(salt),
    iterations: PBKDF2_ITERATIONS,
    verifier: await makeCheck(newKey),
    passphraseChangedAt: Date.now(),
  };
  updates[META_KEY] = newMeta;

  state.changingPassphrase = true;
  try {
    await browser.storage.sync.set(updates);
  } catch (err) {
    state.changingPassphrase = false;
    throw new Error(`Could not save the new passphrase: ${err.message}`);
  }
  state.key = newKey;
  state.meta = newMeta;
  state.records = records;
  state.changingPassphrase = false;
}

async function refreshFromSync(changes) {
  if (!state.key || state.changingPassphrase) return;
  if (!state.key) return;
  let relevant = false;
  for (const key of Object.keys(changes)) if (key.startsWith(RECORD_PREFIX)) relevant = true;
  if (!relevant) return;
  const all = await getAllSync();
  const remote = await importRecordsFromSync(all, state.key);
  let changed = false;
  for (const [id, rec] of remote) {
    const old = state.records.get(id);
    if (newer(rec, old)) { state.records.set(id, rec); changed = true; }
  }
  if (changed) render();
}

async function init() {
  state.deviceId = await getDeviceId();
  const all = await getAllSync();
  state.meta = all[META_KEY] || null;
  setViewForMeta(state.meta);
  if (!state.meta) els.setupView.hidden = false;

  els.setupForm.addEventListener("submit", async ev => {
    ev.preventDefault();
    els.setupError.textContent = "";
    if (els.setupPassphrase.value !== els.setupConfirm.value) {
      els.setupError.textContent = "The passphrases do not match.";
      return;
    }
    try { await setupVault(els.setupPassphrase.value); }
    catch (err) { els.setupError.textContent = err.message; }
  });

  els.restoreFile.addEventListener("change", async () => {
    const file = els.restoreFile.files?.[0];
    if (!file) return;
    els.setupError.textContent = "";
    if (!els.setupPassphrase.value) {
      els.setupError.textContent = "Enter the backup passphrase first.";
      els.restoreFile.value = "";
      return;
    }
    try { await restoreEncryptedBackup(file, els.setupPassphrase.value); }
    catch (err) { els.setupError.textContent = err.message; }
    els.restoreFile.value = "";
  });

  els.unlockForm.addEventListener("submit", async ev => {
    ev.preventDefault();
    els.unlockError.textContent = "";
    try { await unlockVault(els.unlockPassphrase.value); }
    catch (err) { els.unlockError.textContent = err.message || "Could not unlock."; }
  });

  els.lockButton.addEventListener("click", () => lock("Locked."));
  els.searchInput.addEventListener("input", () => { state.query = els.searchInput.value.trim(); renderResults(); });
  els.addLinkButton.addEventListener("click", () => openEditor());
  els.addFolderButton.addEventListener("click", () => { els.folderName.value = ""; els.folderError.textContent = ""; els.folderDialog.showModal(); });
  els.backupButton.addEventListener("click", backup);
  els.changePassphraseButton.addEventListener("click", () => {
    els.currentPassphrase.value = "";
    els.newPassphrase.value = "";
    els.newPassphraseConfirm.value = "";
    els.passphraseError.textContent = "";
    els.passphraseDialog.showModal();
  });
  els.passphraseCancel.addEventListener("click", () => els.passphraseDialog.close());
  els.passphraseForm.addEventListener("submit", async ev => {
    ev.preventDefault();
    els.passphraseError.textContent = "";
    if (els.newPassphrase.value !== els.newPassphraseConfirm.value) {
      els.passphraseError.textContent = "The new passphrases do not match.";
      return;
    }
    try {
      await changePassphrase(els.currentPassphrase.value, els.newPassphrase.value);
      els.passphraseDialog.close();
      showToast("Passphrase changed. Export a new encrypted backup.");
    } catch (err) {
      els.passphraseError.textContent = err.message || "Could not change the passphrase.";
    }
  });
  els.editorForm.addEventListener("submit", ev => { ev.preventDefault(); saveEditor(); });
  els.editorCancel.addEventListener("click", () => els.editorDialog.close());
  els.folderForm.addEventListener("submit", ev => { ev.preventDefault(); createFolder(); });
  els.folderCancel.addEventListener("click", () => els.folderDialog.close());

  for (const ev of ["pointerdown", "keydown", "input"]) {
    document.addEventListener(ev, resetLockTimer, { passive: true });
  }
  window.addEventListener("pagehide", () => { state.key = null; state.records.clear(); });
  browser.storage.onChanged.addListener((changes, area) => {
    if (area === "sync") refreshFromSync(changes).catch(console.error);
  });
}

init().catch(err => {
  console.error(err);
  showToast(`Could not start: ${err.message}`);
});
