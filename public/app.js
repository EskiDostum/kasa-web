"use strict";
const $ = id => document.getElementById(id);
const ITERATIONS = 650000;
const MAX_VAULT_PAYLOAD_LENGTH = 1500000;
const DEFAULT_IDLE_MINUTES = 15;
const VALID_IDLE_MINUTES = [1, 5, 10, 15, 30];
const IDLE_LOCK_KEY = "kasa-idle-minutes";
const IDLE_LOCK_MS = DEFAULT_IDLE_MINUTES * 60 * 1000;
const SESSION_KEEP_ALIVE_MS = 30 * 1000;
const DB_NAME = "kasa-web-local-v2";
let db, user, vault = { Entries: [], Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] };
let keyParts = null, snapshot = null, currentId = null, currentView = "all", currentGroup = "", currentCategory = "", currentSort = "favorites", generatorMode = "random", clipboardTimer, clipboardNonce = 0, totpTimer = null, largeTypeSecret = "", toastTimer, idleTimer, keepAliveTimer, pairingTimer, pairingRequest = null, syncing = false, criticalOp = false, remoteEmptyGuard = false, masterPassword = "", activeSecretKey = "", pendingSecretKey = "", emergencyKitDownloaded = false, secretKeyPromptResolver = null, repromptResolver = null, confirmResolver = null, promptResolver = null, lastPasskeyCount = null, pwnedResults = new Map(), pwnedStatus = "", pwnedChecking = false, idleMinutes = DEFAULT_IDLE_MINUTES, serverIdleMinutes = DEFAULT_IDLE_MINUTES, lastActivityAt = 0, lastRecoveryAt = null;

function b64(bytes) { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); }
function un64(text, label = "Veri") { if (typeof text !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) throw new Error(`${label} Base64 biçiminde geçersiz.`); try { return Uint8Array.from(atob(text), c => c.charCodeAt(0)); } catch { throw new Error(`${label} Base64 biçiminde çözülemedi.`); } }
function b64url(bytes) { return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function un64url(text) { if (typeof text !== "string" || !/^[A-Za-z0-9_-]+$/.test(text) || text.length % 4 === 1) throw new Error("Sunucu cihaz doğrulama verisi Base64URL biçiminde geçersiz."); const value = text.replace(/-/g, "+").replace(/_/g, "/"); return un64(value + "=".repeat((4 - value.length % 4) % 4), "Sunucu cihaz doğrulama verisi"); }
function randomBytes(n) { return crypto.getRandomValues(new Uint8Array(n)); }
function bytesOf(text) { return new TextEncoder().encode(text); }
function openDb() { return new Promise((resolve, reject) => { const req = indexedDB.open(DB_NAME, 1); req.onupgradeneeded = () => req.result.createObjectStore("records"); req.onsuccess = () => { db = req.result; resolve(db); }; req.onerror = () => reject(req.error); }); }
function getLocal(k) { return new Promise((resolve, reject) => { const r = db.transaction("records").objectStore("records").get(k); r.onsuccess = () => resolve(r.result || null); r.onerror = () => reject(r.error); }); }
function putLocal(k, v) { return new Promise((resolve, reject) => { const tx = db.transaction("records", "readwrite"); tx.objectStore("records").put(v, k); tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error); }); }
function deleteLocal(k) { return new Promise((resolve, reject) => { const tx = db.transaction("records", "readwrite"); tx.objectStore("records").delete(k); tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error); }); }
function deviceKeyName(username) { return "device-key:" + username; }
async function getOrCreateDeviceKey(username) { const saved = await getLocal(deviceKeyName(username)); if (saved?.privateKey && saved?.publicKey && saved?.deviceId) return saved; const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]); const device = { deviceId: b64url(randomBytes(24)), privateKey: pair.privateKey, publicKey: await crypto.subtle.exportKey("jwk", pair.publicKey) }; await putLocal(deviceKeyName(username), device); return device; }
async function signedDeviceChallenge(username, device, purpose) { const challenge = await api("/api/device/challenge", { method: "POST", body: JSON.stringify({ username, deviceId: device.deviceId, purpose }) }); const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, device.privateKey, un64url(challenge.challenge)); return { challengeId: challenge.challengeId, signature: b64url(signature) }; }
async function derive(password, salt, iterations, bits) { const material = await crypto.subtle.importKey("raw", bytesOf(password), "PBKDF2", false, ["deriveBits"]); return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, material, bits)); }
const SECRET_KEY_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function encodeSecretKeyBytes(bytes) {
  let bits = 0, val = 0, out = "";
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) { out += SECRET_KEY_ALPHA[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += SECRET_KEY_ALPHA[(val << (5 - bits)) & 31];
  return out;
}
function formatSecretKey(bytes) {
  const s = encodeSecretKeyBytes(bytes);
  return `K3-${s.slice(0, 5)}-${s.slice(5, 10)}-${s.slice(10, 15)}-${s.slice(15, 20)}-${s.slice(20)}`;
}
function generateSecretKey() {
  return formatSecretKey(randomBytes(16));
}
function decodeSecretKey(raw) {
  const cleaned = String(raw || "").toUpperCase().replace(/^K3[-_\s]*/i, "").replace(/[\s-]/g, "");
  if (cleaned.length !== 26) throw new Error("Secret Key biçimi geçersiz (26 karakterli K3-... olmalı).");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = SECRET_KEY_ALPHA.indexOf(ch);
    if (idx === -1) throw new Error("Secret Key geçersiz karakter içeriyor.");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  if (out.length !== 16) throw new Error("Secret Key 128-bit uzunluğunda değil.");
  return new Uint8Array(out);
}
async function hkdf256(ikm, saltBytes, info) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: saltBytes, info: bytesOf(info) }, key, 256));
}
function buildGcmAad(salt, iterations, hasSecretKey) {
  return bytesOf(JSON.stringify({ v: 3, c: "AES-256-GCM", k: "PBKDF2-SHA256", i: iterations, s: salt, sk: !!hasSecretKey }));
}
async function deriveVaultKey(password, salt, iterations) { const raw = await derive(password, un64(salt, "Kasa tuzu"), iterations, 512); const aes = await crypto.subtle.importKey("raw", raw.slice(0, 32), { name: "AES-CBC" }, false, ["encrypt", "decrypt"]); const mac = await crypto.subtle.importKey("raw", raw.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]); keyParts = { version: 2, aes, mac }; raw.fill(0); }
async function deriveV3VaultKey(password, salt, iterations, secretKey = "") {
  const saltBytes = un64(salt, "Kasa tuzu");
  const pwRaw = await derive(password, saltBytes, iterations, 256);
  const pwKey = await hkdf256(pwRaw, saltBytes, "kasa-web-master-key-v3");
  let finalKey = pwKey;
  let hasSecretKey = false;
  if (secretKey) {
    const skBytes = decodeSecretKey(secretKey);
    const skKey = await hkdf256(skBytes, saltBytes, "kasa-web-secret-key-v3");
    finalKey = Uint8Array.from(pwKey, (b, i) => b ^ skKey[i]);
    skBytes.fill(0); skKey.fill(0);
    hasSecretKey = true;
  }
  const gcmKey = await crypto.subtle.importKey("raw", finalKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  pwRaw.fill(0); pwKey.fill(0); finalKey.fill(0);
  keyParts = { version: 3, gcm: gcmKey, hasSecretKey, iterations, salt };
}
const MIN_V2_ITERATIONS = 310000;
const MAX_V2_ITERATIONS = 2000000;
function headerIterations(box) {
  if (box.Version === 1) return 310000;
  if (box.Version === 2 && Number.isInteger(box.KdfIterations) && box.KdfIterations >= MIN_V2_ITERATIONS && box.KdfIterations <= MAX_V2_ITERATIONS) return box.KdfIterations;
  if (box.Version === 3 && box.Cipher === "AES-256-GCM" && box.Kdf === "PBKDF2-SHA256" && typeof box.HasSecretKey === "boolean" && Number.isInteger(box.KdfIterations) && box.KdfIterations >= MIN_V2_ITERATIONS && box.KdfIterations <= MAX_V2_ITERATIONS) return box.KdfIterations;
  throw new Error("Kasa biçimi desteklenmiyor.");
}
function inspectEnvelope(payload) {
  try {
    const box = JSON.parse(new TextDecoder().decode(un64(payload, "Şifreli kasa zarfı")));
    const iterations = headerIterations(box);
    return {
      version: box.Version,
      cipher: box.Version === 3 ? box.Cipher : "AES-256-CBC+HMAC-SHA256",
      kdfIterations: iterations,
      hasSecretKey: box.Version === 3 ? !!box.HasSecretKey : false,
      needsUpgrade: box.Version < 3 || iterations < ITERATIONS
    };
  } catch {
    return null;
  }
}
function macData(version, iv, cipher) { const prefix = Uint8Array.of(version, 0, 0, 0); const out = new Uint8Array(prefix.length + iv.length + cipher.length); out.set(prefix); out.set(iv, prefix.length); out.set(cipher, prefix.length + iv.length); return out; }
async function decryptWithKeyParts(payload, parts, salt = "") {
  const box = JSON.parse(new TextDecoder().decode(un64(payload, "Şifreli kasa zarfı")));
  const iterations = headerIterations(box);
  if (box.Version === 3) {
    if (!parts?.gcm) throw new Error("AES-256-GCM oturum anahtarı eksik.");
    const iv = un64(box.IV, "Kasa IV değeri"), cipher = un64(box.Ciphertext, "Kasa şifreli içeriği");
    const aad = buildGcmAad(salt || parts.salt, iterations, box.HasSecretKey);
    let clear;
    try {
      clear = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, parts.gcm, cipher);
    } catch {
      throw new Error(box.HasSecretKey ? "Ana parola veya Secret Key yanlış ya da kasa verisi değiştirilmiş." : "Ana parola yanlış veya kasa verisi değiştirilmiş.");
    }
    return normalizeVault(JSON.parse(new TextDecoder().decode(clear)));
  }
  const iv = un64(box.IV, "Kasa IV değeri"), cipher = un64(box.Ciphertext, "Kasa şifreli içeriği"), mac = un64(box.MAC, "Kasa MAC değeri");
  const valid = await crypto.subtle.verify("HMAC", parts.mac, mac, macData(box.Version, iv, cipher));
  if (!valid) throw new Error("Ana parola yanlış veya kasa verisi değiştirilmiş.");
  const clear = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, parts.aes, cipher);
  return normalizeVault(JSON.parse(new TextDecoder().decode(clear)));
}
async function verifyPayloadWithCurrentKeys(payload, expectedVault, salt = "") {
  const roundTrip = await decryptWithKeyParts(payload, keyParts, salt || keyParts?.salt || "");
  const expectedEntries = Array.isArray(expectedVault?.Entries) ? expectedVault.Entries : [];
  if (roundTrip.Entries.length !== expectedEntries.length) throw new Error("Şifreleme doğrulaması başarısız: kayıt sayısı eşleşmiyor.");
  if (JSON.stringify(roundTrip) !== JSON.stringify(normalizeVault(JSON.parse(JSON.stringify(expectedVault))))) {
    throw new Error("Şifreleme doğrulaması başarısız: kasa içeriği eşleşmiyor.");
  }
  return true;
}
async function decryptEnvelope(payload, password, salt, secretKey = "") {
  const box = JSON.parse(new TextDecoder().decode(un64(payload, "Şifreli kasa zarfı")));
  const iterations = headerIterations(box);
  if (box.Version === 3) {
    if (box.HasSecretKey && !secretKey) {
      const err = new Error("Bu kasa 128-bit Secret Key (2SKD) ile korunuyor.");
      err.code = "SECRET_KEY_REQUIRED";
      throw err;
    }
    await deriveV3VaultKey(password, salt, iterations, box.HasSecretKey ? secretKey : "");
    const data = await decryptWithKeyParts(payload, keyParts, salt);
    if (iterations < ITERATIONS) await deriveV3VaultKey(password, salt, ITERATIONS, box.HasSecretKey ? secretKey : "");
    return data;
  }
  await deriveVaultKey(password, salt, iterations);
  const data = await decryptWithKeyParts(payload, keyParts, salt);
  if (iterations < ITERATIONS) await deriveVaultKey(password, salt, ITERATIONS);
  return data;
}
const VALID_ENTRY_TYPES = new Set(["login", "card", "bank", "identity", "note", "api", "ssh", "license", "wifi"]);
function normalizeVault(data) { if (Array.isArray(data)) data = { Entries: data, Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] }; if (!data || typeof data !== "object") throw new Error("Kasa içeriği okunamadı."); data.Entries = Array.isArray(data.Entries) ? data.Entries : []; data.Groups = Array.isArray(data.Groups) && data.Groups.length ? data.Groups : ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"]; for (const entry of data.Entries) { entry.Id ||= crypto.randomUUID(); entry.Group ||= data.Groups[0]; entry.Type = VALID_ENTRY_TYPES.has(entry.Type) ? entry.Type : "login"; entry.Fields = entry.Fields && typeof entry.Fields === "object" && !Array.isArray(entry.Fields) ? entry.Fields : {}; entry.CustomFields = Array.isArray(entry.CustomFields) ? entry.CustomFields.filter(f => f && typeof f === "object" && typeof f.label === "string").map(f => ({ label: f.label.trim().slice(0, 80), value: typeof f.value === "string" ? f.value : "", secret: !!f.secret })) : []; entry.Totp = typeof entry.Totp === "string" ? entry.Totp.trim() : ""; entry.History = Array.isArray(entry.History) ? entry.History.filter(h => h && typeof h === "object").slice(0, 10) : []; entry.Favorite = !!entry.Favorite; entry.Archived = !!entry.Archived; entry.RequireReprompt = !!entry.RequireReprompt; entry.DeletedAt = typeof entry.DeletedAt === "string" && entry.DeletedAt ? entry.DeletedAt : null; entry.Tags = Array.isArray(entry.Tags) ? entry.Tags.filter(t => typeof t === "string" && t.trim()).map(t => t.trim()) : []; entry.CreatedAt = typeof entry.CreatedAt === "string" ? entry.CreatedAt : null; entry.UpdatedAt = typeof entry.UpdatedAt === "string" ? entry.UpdatedAt : null; entry.PasswordChangedAt = typeof entry.PasswordChangedAt === "string" ? entry.PasswordChangedAt : null; } return data; }
function isLegacyPayload(payload) { const info = inspectEnvelope(payload); return !!info && info.needsUpgrade; }
async function archivePreMigrationCopy(userId, sourceSnapshot, info) {
  if (!db || !userId || !sourceSnapshot?.payload) return;
  const tag = info ? `v${info.version}-${info.kdfIterations}` : "legacy";
  await putLocal(`pre-migration:${userId}:${tag}:${Date.now()}`, { ...sourceSnapshot, archivedAt: new Date().toISOString(), envelope: info });
}
async function upgradeLegacySnapshotIfNeeded(userId, sourceSnapshot, password, secretKey = "") {
  const info = inspectEnvelope(sourceSnapshot?.payload);
  if (!info || !info.needsUpgrade) return { snapshot: sourceSnapshot, upgraded: false };
  await archivePreMigrationCopy(userId, sourceSnapshot, info);
  const oldKeyParts = keyParts;
  const useSecretKey = info.version === 3 && info.hasSecretKey ? secretKey : "";
  try {
    await deriveV3VaultKey(password, sourceSnapshot.salt, ITERATIONS, useSecretKey);
    const newPayload = await encryptVault(password, sourceSnapshot.salt);
    await verifyPayloadWithCurrentKeys(newPayload, vault, sourceSnapshot.salt);
    return { snapshot: { ...sourceSnapshot, payload: newPayload, pending: true }, upgraded: true };
  } catch (error) {
    keyParts = oldKeyParts;
    throw error;
  }
}
async function encryptVault(password, salt) {
  if (!keyParts || keyParts.version !== 3 || keyParts.salt !== salt) {
    await deriveV3VaultKey(password, salt, ITERATIONS, activeSecretKey || "");
  }
  const clear = bytesOf(JSON.stringify(vault));
  const iv = randomBytes(12);
  const aad = buildGcmAad(salt, keyParts.iterations, keyParts.hasSecretKey);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, keyParts.gcm, clear));
  const box = {
    Version: 3,
    Cipher: "AES-256-GCM",
    Kdf: "PBKDF2-SHA256",
    KdfIterations: keyParts.iterations,
    HasSecretKey: !!keyParts.hasSecretKey,
    IV: b64(iv),
    Ciphertext: b64(cipher)
  };
  const encoded = b64(bytesOf(JSON.stringify(box)));
  clear.fill(0);
  return encoded;
}
function profileKey(id) { return "profile:" + id; } function vaultKey(id) { return "vault:" + id; } function secretKeyStorageName(username) { return "secret-key:" + username; }
function securityStateKey(id) { return "security-state:" + id; }
function securitySnapshotFrom(source) {
  const info = inspectEnvelope(source?.payload);
  if (!info) return null;
  return {
    version: info.version,
    kdfIterations: info.kdfIterations,
    hasSecretKey: !!info.hasSecretKey,
    revision: Number.isInteger(source?.revision) ? source.revision : 0
  };
}
async function detectSecurityDowngrade(userId, candidateSnapshot) {
  if (!db || !userId) return null;
  const prev = await getLocal(securityStateKey(userId));
  const next = securitySnapshotFrom(candidateSnapshot);
  if (!prev || !next) return null;
  const reasons = [];
  if (next.version < prev.highestVersion) reasons.push(`kasa sürümü v${prev.highestVersion} → v${next.version}`);
  if (next.kdfIterations < prev.highestIterations) reasons.push(`KDF iterasyonu ${prev.highestIterations} → ${next.kdfIterations}`);
  if (prev.hasSecretKey && !next.hasSecretKey) reasons.push("Secret Key (2SKD) koruması kaldırılmış");
  if (next.revision < prev.highestRevision) reasons.push(`revizyon ${prev.highestRevision} → ${next.revision} (rollback)`);
  return reasons.length ? "Güvenlik düşürme / geri alma uyarısı: " + reasons.join(", ") + "." : null;
}
async function recordSecurityState(userId, sourceSnapshot, allowDecrease = false) {
  if (!db || !userId) return;
  const next = securitySnapshotFrom(sourceSnapshot);
  if (!next) return;
  const prev = allowDecrease ? null : await getLocal(securityStateKey(userId));
  await putLocal(securityStateKey(userId), {
    highestVersion: Math.max(prev?.highestVersion || 0, next.version),
    highestIterations: Math.max(prev?.highestIterations || 0, next.kdfIterations),
    hasSecretKey: allowDecrease ? next.hasSecretKey : !!(prev?.hasSecretKey || next.hasSecretKey),
    highestRevision: Math.max(prev?.highestRevision || 0, next.revision),
    updatedAt: new Date().toISOString()
  });
}
function recoveryAckKey(username) { return "kasa-recovery-ack:" + username; }
function updateRecoveryAlertBanner() {
  const banner = $("recoveryAlertBanner"), text = $("recoveryAlertText");
  if (!banner || !text) return;
  if (!user || !lastRecoveryAt) { banner.classList.add("hidden"); text.textContent = ""; return; }
  let ack = "";
  try { ack = localStorage.getItem(recoveryAckKey(user.username)) || ""; } catch {}
  if (ack && ack === lastRecoveryAt) { banner.classList.add("hidden"); text.textContent = ""; return; }
  text.textContent = `Uyarı: Bu hesapta son cihaz kurtarma/sıfırlama işlemi: ${lastRecoveryAt}. Bu işlemi sen yapmadıysan parolanı değiştir ve onaylı cihazları kontrol et.`;
  banner.classList.remove("hidden");
}
function dismissRecoveryAlert() {
  if (user && lastRecoveryAt) {
    try { localStorage.setItem(recoveryAckKey(user.username), lastRecoveryAt); } catch {}
  }
  const banner = $("recoveryAlertBanner");
  if (banner) banner.classList.add("hidden");
}
function localBackupPrefixes(userId) {
  return [
    { prefix: `pre-migration:${userId}:`, label: "Sürüm geçişi yedeği" },
    { prefix: `conflict-local:${userId}:`, label: "Çakışma (yerel kopya)" },
    { prefix: `conflict-remote:${userId}:`, label: "Çakışma (bulut kopyası)" },
    { prefix: `conflict-import:${userId}:`, label: "İçe aktarma öncesi yedek" },
    { prefix: `unimported-vault:${userId}:`, label: "Ayrılan yerel kasa" }
  ];
}
function listLocalBackups(userId) {
  if (!db || !userId) return Promise.resolve([]);
  const defs = localBackupPrefixes(userId);
  return new Promise((resolve, reject) => {
    const out = [];
    const req = db.transaction("records").objectStore("records").openCursor();
    req.onsuccess = () => {
      const cursor = req.result;
      if (!cursor) {
        out.sort((a, b) => b.sortTime - a.sortTime);
        return resolve(out.slice(0, 50));
      }
      const key = String(cursor.key || "");
      const def = defs.find(d => key.startsWith(d.prefix));
      const val = cursor.value;
      if (def && val && typeof val.salt === "string" && typeof val.payload === "string") {
        const tsMatch = key.match(/:(\d{10,})$/);
        const sortTime = val.archivedAt ? Date.parse(val.archivedAt) : (tsMatch ? Number(tsMatch[1]) : 0);
        out.push({ key, label: def.label, value: val, envelope: val.envelope || inspectEnvelope(val.payload), sortTime: Number.isFinite(sortTime) ? sortTime : 0 });
      }
      cursor.continue();
    };
    req.onerror = () => reject(req.error);
  });
}
function downloadLocalBackup(item) {
  if (!user || !item?.value) return;
  const exportData = {
    format: "kasa-encrypted-export-v1",
    exportedAt: new Date().toISOString(),
    account: user.username,
    backupKind: item.label,
    revision: Number.isSafeInteger(item.value.revision) ? item.value.revision : 0,
    salt: item.value.salt,
    payload: item.value.payload
  };
  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob), link = document.createElement("a");
  const stamp = item.sortTime ? new Date(item.sortTime).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);
  link.href = url; link.download = `kasa-kurtarma-${user.username}-${stamp}.kasa`;
  document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  toast("Şifreli kurtarma yedeği indirildi.");
}
function escapeHtml(text) { return String(text || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }
function finishSecretKeyPrompt(result) {
  const resolver = secretKeyPromptResolver;
  secretKeyPromptResolver = null;
  const dialog = $("secretKeyPromptDialog");
  if (dialog?.open) dialog.close();
  if ($("promptSecretKeyInput")) $("promptSecretKeyInput").value = "";
  if ($("secretKeyPromptMessage")) $("secretKeyPromptMessage").textContent = "";
  if (resolver) resolver(result);
}
function promptSecretKey(initialError = "") {
  if (secretKeyPromptResolver) finishSecretKeyPrompt(null);
  return new Promise(resolve => {
    secretKeyPromptResolver = resolve;
    $("promptSecretKeyInput").value = "";
    $("rememberSecretKey").checked = true;
    $("secretKeyPromptMessage").textContent = initialError;
    $("secretKeyPromptDialog").showModal();
    $("promptSecretKeyInput").focus();
  });
}
async function decryptVaultWithSecretKeyPrompt(username, payload, password, salt, options = {}) {
  const info = inspectEnvelope(payload);
  const needsSk = !!(info && info.version === 3 && info.hasSecretKey);
  if (!needsSk) {
    const data = await decryptEnvelope(payload, password, salt, "");
    if (!options.keepActiveState) activeSecretKey = "";
    return { vault: data, secretKey: "" };
  }
  const stored = options.preferredSecretKey || activeSecretKey || (await getLocal(secretKeyStorageName(username))) || "";
  let lastError = "";
  if (stored) {
    try {
      const normalized = formatSecretKey(decodeSecretKey(stored));
      const data = await decryptEnvelope(payload, password, salt, normalized);
      if (!options.keepActiveState) activeSecretKey = normalized;
      return { vault: data, secretKey: normalized };
    } catch (error) {
      if (error.code !== "SECRET_KEY_REQUIRED") lastError = "Kayıtlı Secret Key ile kasa açılamadı. Güncel K3-... anahtarını gir.";
    }
  }
  while (true) {
    const input = await promptSecretKey(lastError);
    if (!input) throw new Error("Secret Key girilmedi; kasa açılamadı.");
    let normalized;
    try {
      normalized = formatSecretKey(decodeSecretKey(input.secretKey));
    } catch (error) {
      lastError = error.message;
      continue;
    }
    try {
      const data = await decryptEnvelope(payload, password, salt, normalized);
      if (input.remember && !options.skipRemember) await putLocal(secretKeyStorageName(username), normalized);
      if (!options.keepActiveState) activeSecretKey = normalized;
      return { vault: data, secretKey: normalized };
    } catch (error) {
      lastError = error.message;
    }
  }
}
function buildEmergencyKitHtml(username, secretKey, createdDate) {
  const safeUser = escapeHtml(username);
  const safeKey = escapeHtml(secretKey);
  const safeDate = escapeHtml(createdDate);
  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>Kasa Web — Acil Durum Kiti (${safeUser})</title>
<style>
  body{font-family:"Segoe UI",Arial,sans-serif;background:#f4f6f5;color:#1b2421;margin:0;padding:32px}
  .card{max-width:720px;margin:0 auto;background:#fff;border:2px solid #2b6b62;border-radius:14px;padding:32px;box-shadow:0 8px 28px rgba(0,0,0,.08)}
  .eyebrow{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#2b6b62;font-weight:700;margin:0 0 6px}
  h1{margin:0 0 8px;font-size:26px}
  .meta{color:#4d5c57;font-size:13px;margin:0 0 24px}
  .box{border:1.5px solid #cbd6d2;border-radius:10px;padding:16px 18px;margin-bottom:16px;background:#f9fbfa}
  .label{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:#4d5c57;margin-bottom:8px}
  .secret{font:700 21px/1.4 Consolas,ui-monospace,monospace;letter-spacing:.06em;color:#0f3d37;word-break:break-all}
  .blank{border-style:dashed;min-height:42px}
  .notes{font-size:13px;line-height:1.55;color:#33423d;margin-top:20px;padding-top:16px;border-top:1px solid #d9e2df}
  @media print{body{background:#fff;padding:0}.card{box-shadow:none;border-color:#111}}
</style>
</head>
<body>
<main class="card">
  <p class="eyebrow">Kasa Web · 2SKD Kurtarma Kartı</p>
  <h1>Acil Durum Kiti</h1>
  <p class="meta">Hesap: <strong>${safeUser}</strong> · Tarih: <strong>${safeDate}</strong> · Biçim: <strong>Version 3 (AES-256-GCM + HKDF-SHA256)</strong></p>
  <section class="box">
    <div class="label">128-bit Secret Key (Sunucuda saklanmaz)</div>
    <div class="secret">${safeKey}</div>
  </section>
  <section class="box blank">
    <div class="label">Ana Parola (Güvenlik için boş bırakıldı — yalnızca kağıda elle yazın)</div>
  </section>
  <section class="notes">
    <p><strong>Önemli:</strong> Yeni bir tarayıcıda kasanızı açmak için hem ana parolanız hem de yukarıdaki <strong>Secret Key</strong> gerekir. Sunucu bu anahtarı hiçbir zaman görmez ve kaybolursa kasanız kurtarılamaz.</p>
    <p>Bu belgeyi yazdırıp güvenli bir fiziksel yerde saklayın veya çevrimdışı şifreli bir yedeğe alın.</p>
  </section>
</main>
</body>
</html>`;
}
function downloadEmergencyKitFile(secretKey) {
  if (!user || !secretKey) return;
  const date = new Date().toISOString().slice(0, 10);
  const safeFileUser = user.username.replace(/[^a-zA-Z0-9_-]/g, "_") || "kasa";
  const html = buildEmergencyKitHtml(user.username, secretKey, date);
  const blob = new Blob([html], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob), link = document.createElement("a");
  link.href = url; link.download = `kasa-emergency-kit-${safeFileUser}-${date}.html`;
  document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  emergencyKitDownloaded = true;
  syncEnableSecretKeyButton();
  toast("Acil Durum Kiti indirildi.");
}
function syncEnableSecretKeyButton() {
  if ($("enableSecretKey")) $("enableSecretKey").disabled = !(emergencyKitDownloaded && $("confirmEmergencyKit").checked);
}
function openSecretKeyManager() {
  if (!snapshot) { toast("Önce kasanın yüklenmesini bekle."); return; }
  const info = inspectEnvelope(snapshot.payload);
  const enabled = !!(info && info.version === 3 && info.hasSecretKey);
  $("secretKeyMessage").textContent = "";
  $("confirmEmergencyKit").checked = false;
  emergencyKitDownloaded = false;
  if (enabled) {
    pendingSecretKey = "";
    $("secretKeyStatus").textContent = "Durum: Etkin (Version 3 · AES-256-GCM + 128-bit 2SKD). Yeni cihazlarda giriş için bu anahtar gerekir.";
    $("secretKeyValue").textContent = activeSecretKey || "Kayıtlı anahtar bu oturumda bellekte bulunamadı.";
    $("secretKeyBox").classList.toggle("hidden", !activeSecretKey);
    $("secretKeyEnableControls").classList.add("hidden");
    $("secretKeyActiveControls").classList.remove("hidden");
    $("redownloadEmergencyKit").disabled = !activeSecretKey;
  } else {
    pendingSecretKey = generateSecretKey();
    $("secretKeyStatus").textContent = "Durum: Kapalı (isteğe bağlı). Etkinleştirirsen kasan ana parolaya ek olarak aşağıdaki 128-bit Secret Key ile korunur.";
    $("secretKeyValue").textContent = pendingSecretKey;
    $("secretKeyBox").classList.remove("hidden");
    $("secretKeyEnableControls").classList.remove("hidden");
    $("secretKeyActiveControls").classList.add("hidden");
    syncEnableSecretKeyButton();
  }
  $("secretKeyDialog").showModal();
}
async function enableSecretKeyProtection() {
  if (!user || !snapshot || !masterPassword || !pendingSecretKey) return;
  if (!emergencyKitDownloaded || !$("confirmEmergencyKit").checked) {
    $("secretKeyMessage").textContent = "Önce Acil Durum Kitini indirip onay kutusunu işaretle.";
    return;
  }
  if (!navigator.onLine) { $("secretKeyMessage").textContent = "Secret Key etkinleştirmek için internet bağlantısı gerekir."; return; }
  if (syncing) { $("secretKeyMessage").textContent = "Kasa eşitleniyor; birkaç saniye sonra tekrar dene."; return; }
  if (snapshot.pending) { $("secretKeyMessage").textContent = "Önce kasanın Turso ile eşitlenmesini bekle."; return; }
  const oldSnapshot = snapshot, oldKeyParts = keyParts, oldSecretKey = activeSecretKey, nextKey = pendingSecretKey;
  let newSalt = "", newPayload = "";
  $("enableSecretKey").disabled = true; syncing = true; criticalOp = true;
  $("secretKeyMessage").textContent = "Kasa 2SKD (Secret Key) ile yeniden şifreleniyor…";
  let committed = false;
  try {
    await archivePreMigrationCopy(user.id, oldSnapshot, inspectEnvelope(oldSnapshot.payload));
    newSalt = b64(randomBytes(16));
    await deriveV3VaultKey(masterPassword, newSalt, ITERATIONS, nextKey);
    newPayload = await encryptVault(masterPassword, newSalt);
    await verifyPayloadWithCurrentKeys(newPayload, vault, newSalt);
    const write = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: newSalt, payload: newPayload, expectedRevision: oldSnapshot.revision }) });
    committed = true;
    activeSecretKey = nextKey;
    pendingSecretKey = "";
    snapshot = { salt: newSalt, payload: newPayload, revision: write.current.revision, pending: false };
    await putLocal(vaultKey(user.id), snapshot);
    await putLocal(secretKeyStorageName(user.username), nextKey);
    await recordSecurityState(user.id, snapshot);
    $("secretKeyDialog").close();
    status("Secret Key etkin · revizyon " + snapshot.revision);
    toast("128-bit Secret Key (2SKD) etkinleştirildi.");
  } catch (error) {
    if (!committed && newPayload && !(error.status >= 400 && error.status < 500) && error.status !== 503) {
      try {
        const remote = (await api("/api/vault")).vault;
        if (remote && remote.salt === newSalt && remote.payload === newPayload) {
          committed = true;
          activeSecretKey = nextKey;
          pendingSecretKey = "";
          snapshot = { salt: newSalt, payload: newPayload, revision: remote.revision, pending: false };
          await putLocal(vaultKey(user.id), snapshot);
          await putLocal(secretKeyStorageName(user.username), nextKey);
          await recordSecurityState(user.id, snapshot);
          $("secretKeyDialog").close();
          status("Secret Key etkin · revizyon " + snapshot.revision);
          toast("128-bit Secret Key (2SKD) sunucuda doğrulandı ve etkinleştirildi.");
        }
      } catch {}
    }
    if (!committed) {
      keyParts = oldKeyParts;
      activeSecretKey = oldSecretKey;
      $("secretKeyMessage").textContent = error.message;
    }
  } finally {
    syncing = false;
    criticalOp = false;
    syncEnableSecretKeyButton();
    if (user) checkIdleLock();
  }
}
async function disableSecretKeyProtection() {
  if (!user || !snapshot || !masterPassword) return;
  if (!await askConfirm("Secret Key (2SKD) korumasını kapatıp kasayı yalnızca ana parola ile şifrelemek istiyor musun?", { title: "Secret Key kapatılsın mı?", okText: "Kapat" })) return;
  if (!navigator.onLine) { $("secretKeyMessage").textContent = "Secret Key kapatmak için internet bağlantısı gerekir."; return; }
  if (syncing) { $("secretKeyMessage").textContent = "Kasa eşitleniyor; birkaç saniye sonra tekrar dene."; return; }
  if (snapshot.pending) { $("secretKeyMessage").textContent = "Önce kasanın Turso ile eşitlenmesini bekle."; return; }
  const oldSnapshot = snapshot, oldKeyParts = keyParts, oldSecretKey = activeSecretKey;
  let newSalt = "", newPayload = "", committed = false;
  $("disableSecretKey").disabled = true; syncing = true; criticalOp = true;
  $("secretKeyMessage").textContent = "Kasa yalnızca ana parola ile yeniden şifreleniyor…";
  try {
    await archivePreMigrationCopy(user.id, oldSnapshot, inspectEnvelope(oldSnapshot.payload));
    newSalt = b64(randomBytes(16));
    await deriveV3VaultKey(masterPassword, newSalt, ITERATIONS, "");
    newPayload = await encryptVault(masterPassword, newSalt);
    await verifyPayloadWithCurrentKeys(newPayload, vault, newSalt);
    const write = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: newSalt, payload: newPayload, expectedRevision: oldSnapshot.revision, allowDisableSecretKey: true }) });
    committed = true;
    activeSecretKey = "";
    snapshot = { salt: newSalt, payload: newPayload, revision: write.current.revision, pending: false };
    await putLocal(vaultKey(user.id), snapshot);
    await deleteLocal(secretKeyStorageName(user.username));
    await recordSecurityState(user.id, snapshot, true);
    $("secretKeyDialog").close();
    status("Secret Key kapatıldı · revizyon " + snapshot.revision);
    toast("Secret Key kapatıldı; kasa yalnızca ana parolayla korunuyor.");
  } catch (error) {
    if (!committed && newPayload && !(error.status >= 400 && error.status < 500) && error.status !== 503) {
      try {
        const remote = (await api("/api/vault")).vault;
        if (remote && remote.salt === newSalt && remote.payload === newPayload) {
          committed = true;
          activeSecretKey = "";
          snapshot = { salt: newSalt, payload: newPayload, revision: remote.revision, pending: false };
          await putLocal(vaultKey(user.id), snapshot);
          await deleteLocal(secretKeyStorageName(user.username));
          await recordSecurityState(user.id, snapshot, true);
          $("secretKeyDialog").close();
          status("Secret Key kapatıldı · revizyon " + snapshot.revision);
          toast("Secret Key kapatma işlemi sunucuda doğrulandı.");
        }
      } catch {}
    }
    if (!committed) {
      keyParts = oldKeyParts;
      activeSecretKey = oldSecretKey;
      $("secretKeyMessage").textContent = error.message;
    }
  } finally {
    syncing = false;
    criticalOp = false;
    $("disableSecretKey").disabled = false;
    if (user) checkIdleLock();
  }
}
async function deriveAuthKeyV2(password, authSaltB64, iterations = ITERATIONS) {
  const saltBytes = un64(authSaltB64, "Auth tuzu");
  const stretched = await derive(password, saltBytes, iterations, 256);
  const authKeyBytes = await hkdf256(stretched, saltBytes, "kasa-web-auth-v2");
  const encoded = b64(authKeyBytes);
  stretched.fill(0);
  authKeyBytes.fill(0);
  return encoded;
}
async function prepareAuthFields(username, password, currentPrefix = false) {
  const params = await api("/api/auth/params", { method: "POST", body: JSON.stringify({ username }) });
  if (params.mode === "v2" && params.authSalt) {
    const authKey = await deriveAuthKeyV2(password, params.authSalt, params.iterations || ITERATIONS);
    return currentPrefix ? { currentAuthKey: authKey } : { authKey };
  }
  return currentPrefix ? { currentPassword: password } : { password };
}
async function verifyMasterPasswordLocal(candidate) {
  if (typeof candidate !== "string" || !candidate || !masterPassword) return false;
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", bytesOf(candidate)),
    crypto.subtle.digest("SHA-256", bytesOf(masterPassword))
  ]);
  const x = new Uint8Array(a), y = new Uint8Array(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  x.fill(0); y.fill(0);
  return diff === 0;
}
function finishReprompt(ok) {
  const resolver = repromptResolver;
  repromptResolver = null;
  const dlg = $("repromptDialog");
  if (dlg?.open) dlg.close();
  if ($("repromptPassword")) $("repromptPassword").value = "";
  if ($("repromptMessage")) $("repromptMessage").textContent = "";
  if (resolver) resolver(!!ok);
}
async function ensureReprompt(entry, actionLabel = "Bu işlem") {
  if (!entry?.RequireReprompt) return true;
  if (repromptResolver) finishReprompt(false);
  return new Promise(resolve => {
    repromptResolver = resolve;
    $("repromptEntryLabel").textContent = `“${entry.Title || "Kayıt"}” için ${actionLabel} öncesinde ana parolanı tekrar doğrula.`;
    $("repromptPassword").value = "";
    $("repromptMessage").textContent = "";
    $("repromptDialog").showModal();
    $("repromptPassword").focus();
  });
}
async function sha1Hex(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", bytesOf(text)));
  return Array.from(digest, b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}
function parseHibpSuffixes(suffixText) {
  const map = new Map();
  for (const line of String(suffixText || "").split(/\r?\n/)) {
    const [suffix, count] = line.trim().toUpperCase().split(":");
    if (suffix && count && /^[0-9A-F]{35}$/.test(suffix)) map.set(suffix, Number(count) || 0);
  }
  return map;
}
async function checkPwnedPasswords() {
  if (pwnedChecking) return;
  if (!navigator.onLine) { toast("HIBP kontrolü için internet bağlantısı gerekir."); return; }
  if (!await askConfirm("İsteğe bağlı sızıntı kontrolü: her benzersiz parolanın SHA-1 özetinin YALNIZCA ilk 5 karakteri sunucu vekili üzerinden Have I Been Pwned API’sine (Add-Padding: true) gönderilecek. Tam parola ve tam hash cihazdan çıkmaz. Devam edilsin mi?", { title: "HIBP Sızıntı Kontrolü", okText: "Kontrol et" })) return;
  pwnedChecking = true;
  pwnedStatus = "Kontrol ediliyor…";
  if (currentView === "watchtower") renderWatchtower();
  try {
    const activeEntries = (vault.Entries || []).filter(e => !e.DeletedAt && !e.Archived && e.Password);
    const byPrefix = new Map();
    const hashes = new Map();
    for (const entry of activeEntries) {
      let full = hashes.get(entry.Password);
      if (!full) { full = await sha1Hex(entry.Password); hashes.set(entry.Password, full); }
      const prefix = full.slice(0, 5);
      if (!byPrefix.has(prefix)) byPrefix.set(prefix, new Set());
      byPrefix.get(prefix).add(full.slice(5));
    }
    const nextResults = new Map();
    const breachedSuffixes = new Map();
    for (const [prefix, wanted] of byPrefix) {
      const resp = await api("/api/watchtower/pwned-range", { method: "POST", body: JSON.stringify({ prefix }) });
      const table = parseHibpSuffixes(resp.suffixes);
      for (const suf of wanted) {
        const count = table.get(suf) || 0;
        if (count > 0) breachedSuffixes.set(prefix + suf, count);
      }
    }
    for (const entry of activeEntries) {
      const count = breachedSuffixes.get(hashes.get(entry.Password)) || 0;
      if (count > 0) nextResults.set(entry.Id, count);
    }
    pwnedResults = nextResults;
    pwnedStatus = nextResults.size
      ? `${nextResults.size} kayıtta bilinen veri sızıntısı eşleşmesi bulundu.`
      : `Temiz: ${activeEntries.length} aktif parola kontrol edildi, sızıntı eşleşmesi bulunmadı.`;
    toast(pwnedStatus);
  } catch (error) {
    pwnedStatus = error.message;
    toast(error.message);
  } finally {
    pwnedChecking = false;
    if (currentView === "watchtower") renderWatchtower();
  }
}
async function renderPasskeyList() {
  const list = $("passkeyList");
  if (!list) return;
  list.replaceChildren();
  try {
    const result = await api("/api/passkeys");
    const items = result.passkeys || [];
    lastPasskeyCount = items.length;
    for (const pk of items) {
      const row = document.createElement("div");
      row.className = "device-row";
      const name = document.createElement("strong");
      name.textContent = pk.name;
      const date = document.createElement("small");
      date.textContent = `Eklendi: ${pk.createdAt}${pk.lastUsedAt ? " · Son kullanım: " + pk.lastUsedAt : ""}`;
      const del = document.createElement("button");
      del.type = "button";
      del.className = "danger";
      del.textContent = "Kaldır";
      del.onclick = () => deletePasskey(pk.id, pk.name);
      row.append(name, date, del);
      list.append(row);
    }
    if (!items.length) list.textContent = "Kayıtlı passkey yok (isteğe bağlı donanım/biyometrik 2FA).";
  } catch {
    list.textContent = "Passkey listesi alınamadı.";
  }
}
async function registerPasskey() {
  const msg = $("passkeyMessage");
  msg.textContent = "";
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    msg.textContent = "Bu tarayıcı WebAuthn / Passkey desteklemiyor.";
    return;
  }
  const name = $("passkeyName").value.trim() || "Passkey";
  const password = $("deviceAdminPassword").value;
  if (!password) {
    msg.textContent = "Passkey eklemek için yukarıdaki ‘Ana parola ile onayla’ alanına ana parolanı gir.";
    return;
  }
  try {
    const authFields = await prepareAuthFields(user.username, password);
    const opts = await api("/api/passkeys/register/options", { method: "POST", body: "{}" });
    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: un64url(opts.challenge),
        rp: opts.rp,
        user: { id: un64url(opts.user.id), name: opts.user.name, displayName: opts.user.displayName },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        excludeCredentials: (opts.excludeCredentials || []).map(c => ({ id: un64url(c.id), type: "public-key", transports: c.transports })),
        authenticatorSelection: { userVerification: "preferred" },
        timeout: 60000,
        attestation: "none"
      }
    });
    const spki = credential.response.getPublicKey?.();
    if (!spki) throw new Error("Tarayıcı passkey açık anahtarını dışa aktaramadı.");
    await api("/api/passkeys/register/verify", {
      method: "POST",
      body: JSON.stringify({
        challengeId: opts.challengeId,
        credentialId: credential.id,
        name,
        clientDataJSON: b64url(credential.response.clientDataJSON),
        authenticatorData: b64url(credential.response.getAuthenticatorData()),
        publicKeySpki: b64url(spki),
        transports: credential.response.getTransports?.() || [],
        ...authFields
      })
    });
    $("passkeyName").value = "";
    $("deviceAdminPassword").value = "";
    msg.textContent = `${name} eklendi. Sonraki çevrimiçi girişlerde bu passkey istenecek.`;
    await renderPasskeyList();
  } catch (error) {
    msg.textContent = error.message || "Passkey eklenemedi.";
  }
}
async function deletePasskey(id, name) {
  const msg = $("passkeyMessage");
  const password = $("deviceAdminPassword").value;
  if (!password) { msg.textContent = "Passkey kaldırmak için yukarıdaki ana parola alanını doldur."; return; }
  if (!await askConfirm(`“${name}” passkey kaydı silinsin mi?`, { title: "Passkey kaldır", okText: "Sil", danger: true })) return;
  try {
    const authFields = await prepareAuthFields(user.username, password);
    await api("/api/passkeys/delete", { method: "POST", body: JSON.stringify({ id, ...authFields }) });
    $("deviceAdminPassword").value = "";
    msg.textContent = "Passkey kaldırıldı.";
    await renderPasskeyList();
  } catch (error) {
    msg.textContent = error.message;
  }
}
async function requestPasskeyAssertion(username) {
  const opts = await api("/api/passkeys/login/options", { method: "POST", body: JSON.stringify({ username }) });
  if (!opts.required) return null;
  if (!window.PublicKeyCredential || !navigator.credentials?.get) {
    const err = new Error("Bu hesap Passkey gerektiriyor ancak tarayıcı WebAuthn desteklemiyor.");
    err.code = "PASSKEY_REQUIRED";
    throw err;
  }
  let assertion;
  try {
    assertion = await navigator.credentials.get({
      publicKey: {
        challenge: un64url(opts.challenge),
        rpId: opts.rpId,
        allowCredentials: (opts.allowCredentials || []).map(c => ({ id: un64url(c.id), type: "public-key", transports: c.transports })),
        userVerification: "preferred",
        timeout: 60000
      }
    });
  } catch (error) {
    const err = new Error(error?.name === "NotAllowedError" ? "Passkey doğrulaması iptal edildi veya zaman aşımına uğradı." : (error?.message || "Passkey doğrulaması başarısız."));
    err.code = "PASSKEY_FAILED";
    throw err;
  }
  return {
    challengeId: opts.challengeId,
    credentialId: assertion.id,
    clientDataJSON: b64url(assertion.response.clientDataJSON),
    authenticatorData: b64url(assertion.response.authenticatorData),
    signature: b64url(assertion.response.signature)
  };
}
function finishConfirm(result) {
  const resolver = confirmResolver;
  confirmResolver = null;
  const dlg = $("confirmDialog");
  if (dlg?.open) dlg.close();
  if (resolver) resolver(!!result);
}
function askConfirm(text, options = {}) {
  if (confirmResolver) finishConfirm(false);
  return new Promise(resolve => {
    confirmResolver = resolve;
    $("confirmTitle").textContent = options.title || "Onay";
    $("confirmText").textContent = text;
    const ok = $("acceptConfirm");
    ok.textContent = options.okText || "Onayla";
    ok.className = options.danger ? "danger" : "primary";
    $("confirmDialog").showModal();
    ok.focus();
  });
}
function finishPrompt(value) {
  const resolver = promptResolver;
  promptResolver = null;
  const dlg = $("promptDialog");
  if (dlg?.open) dlg.close();
  if ($("promptInput")) $("promptInput").value = "";
  if (resolver) resolver(value);
}
function askPrompt(title, label, defaultValue = "") {
  if (promptResolver) finishPrompt(null);
  return new Promise(resolve => {
    promptResolver = resolve;
    $("promptTitle").textContent = title;
    $("promptLabel").textContent = label;
    $("promptInput").value = defaultValue;
    $("promptDialog").showModal();
    $("promptInput").focus();
  });
}
function lastExportKey(username) { return "kasa-last-export:" + username; }
function getLastExportDate(username) {
  try {
    const raw = localStorage.getItem(lastExportKey(username));
    return raw ? new Date(raw) : null;
  } catch { return null; }
}
function staleTrashEntries() {
  const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
  return (vault.Entries || []).filter(e => {
    if (!e.DeletedAt) return false;
    const t = Date.parse(e.DeletedAt);
    return Number.isFinite(t) && t < cutoff;
  });
}
async function upgradeToAuthV2() {
  const currentPassword = $("currentMasterPassword").value;
  const msg = $("passwordChangeMessage");
  if (!navigator.onLine) { msg.textContent = "Auth v2 geçişi için internet bağlantısı gerekir."; return; }
  if (syncing) { msg.textContent = "Kasa eşitleniyor veya parola değiştiriliyor; birkaç saniye sonra tekrar dene."; return; }
  if (!currentPassword) { msg.textContent = "Önce ‘Mevcut ana parola’ alanını doldur."; return; }
  const btn = $("upgradeAuthV2");
  btn.disabled = true; syncing = true; criticalOp = true;
  msg.textContent = "Auth v2 doğrulayıcısı oluşturuluyor…";
  try {
    const authFields = await prepareAuthFields(user.username, currentPassword, true);
    const newAuthSalt = b64(randomBytes(16));
    const newAuthKey = await deriveAuthKeyV2(currentPassword, newAuthSalt, ITERATIONS);
    const res = await api("/api/password/upgrade-auth", {
      method: "POST",
      body: JSON.stringify({ ...authFields, newAuthSalt, newAuthKey, clientIterations: ITERATIONS })
    });
    if (res.authTag) {
      const cached = await getLocal("user:" + user.username);
      if (cached) await putLocal("user:" + user.username, { ...cached, authTag: res.authTag });
    }
    $("currentMasterPassword").value = "";
    if (res.historyUpdated === false) {
      msg.textContent = "Auth v2 etkinleştirildi, ancak eski sürüm geçmişi kayıtlarının etiketi güncellenemedi.";
      toast("Auth v2 etkin · sürüm geçmişi etiketi güncellenemedi.");
    } else {
      msg.textContent = "Auth v2 etkin: sonraki girişlerde ana parolan ağ üzerinden hiç gönderilmeyecek.";
      toast("Auth v2 etkinleştirildi.");
    }
  } catch (error) {
    msg.textContent = error.message;
  } finally {
    syncing = false;
    criticalOp = false;
    btn.disabled = false;
    if (user) checkIdleLock();
  }
}
function status(text, kind = "") { $("syncStatus").textContent = text; $("syncInfo").textContent = "● " + text; $("syncInfo").className = "sync-info " + kind; }
function message(text, isError = true) { const el = $("loginMessage"); el.textContent = text; el.className = "message" + (isError ? " error" : ""); }
function toast(text) { const el = $("toast"); el.textContent = text; el.classList.add("show"); clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove("show"), 2400); }
async function api(url, options = {}) {
  if (typeof url !== "string" || !url.startsWith("/api/") || url.startsWith("//")) throw new Error("Geçersiz API adresi; dış istek engellendi.");
  const response = await fetch(url, { credentials: "same-origin", cache: "no-store", ...options, headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) } });
  let body = {};
  try { body = await response.json(); } catch {}
  if (!response.ok) { const e = new Error(body.error || `İstek başarısız (${response.status}).`); e.status = response.status; e.body = body; throw e; }
  return body;
}
function loadIdleMinutes() {
  try {
    const saved = Number(localStorage.getItem(IDLE_LOCK_KEY));
    return VALID_IDLE_MINUTES.includes(saved) ? saved : DEFAULT_IDLE_MINUTES;
  } catch { return DEFAULT_IDLE_MINUTES; }
}
function effectiveIdleMinutes() {
  return Math.max(1, Math.min(idleMinutes, serverIdleMinutes));
}
function effectiveIdleMs() {
  return effectiveIdleMinutes() * 60 * 1000;
}
function syncIdleLockUi() {
  const select = $("idleLockSelect");
  const hint = $("idleLockHint");
  if (select) {
    select.value = String(idleMinutes);
    for (const option of select.options) {
      const val = Number(option.value);
      option.disabled = val > serverIdleMinutes;
    }
  }
  if (hint) {
    const effective = effectiveIdleMinutes();
    hint.textContent = `Etkin kilit süresi: ${effective} dk (sunucu üst sınırı: ${serverIdleMinutes} dk).`;
  }
}
function setIdleMinutes(value) {
  const parsed = Number(value);
  if (!VALID_IDLE_MINUTES.includes(parsed)) return;
  idleMinutes = Math.min(parsed, serverIdleMinutes);
  try { localStorage.setItem(IDLE_LOCK_KEY, String(idleMinutes)); } catch {}
  syncIdleLockUi();
  if (user) resetIdleLock();
  toast(`Otomatik kilit süresi ${effectiveIdleMinutes()} dakika olarak ayarlandı.`);
}
function checkIdleLock() {
  if (!user || !lastActivityAt || criticalOp) return false;
  if (Date.now() - lastActivityAt >= effectiveIdleMs()) {
    logout(true);
    return true;
  }
  return false;
}
function resetIdleLock() {
  clearTimeout(idleTimer);
  if (!user) return;
  lastActivityAt = Date.now();
  idleTimer = setTimeout(() => { if (!checkIdleLock()) resetIdleLock(); }, effectiveIdleMs());
}
async function pingSession() {
  if (!user || checkIdleLock()) return;
  const isActive = (Date.now() - lastActivityAt) < (SESSION_KEEP_ALIVE_MS * 2);
  try {
    const result = await api("/api/session/ping", { method: "POST", body: JSON.stringify({ active: isActive }) });
    if (Number.isInteger(result.idleMinutes) && result.idleMinutes >= 1) {
      serverIdleMinutes = result.idleMinutes;
      syncIdleLockUi();
      if (checkIdleLock()) return;
    }
  } catch (error) { if (error.status === 401) logout(true); }
}
function startSessionKeepAlive() {
  clearInterval(keepAliveTimer);
  if (!user) return;
  keepAliveTimer = setInterval(pingSession, SESSION_KEEP_ALIVE_MS);
}
function showApp() { $("loginView").classList.add("hidden"); $("appView").classList.remove("hidden"); $("accountName").textContent = user.username; renderCategories(); renderGroups(); renderEntries(); syncIdleLockUi(); resetIdleLock(); startSessionKeepAlive(); updateRecoveryAlertBanner(); setTimeout(showConflictPrompt, 0); }
async function showConflictPrompt() { if (!user) return; const remote = await getLocal("conflict:" + user.id); if (remote && !$("conflictDialog").open) $("conflictDialog").showModal(); }
async function resolveConflict(useLocal) { const key = "conflict:" + user.id, remote = await getLocal(key); if (!remote || !snapshot) { $("conflictDialog").close(); return; } const local = snapshot; if (useLocal) { await putLocal("conflict-remote:" + user.id + ":" + remote.revision, remote); snapshot = { ...local, revision: remote.revision, pending: true, forcePush: true }; await putLocal(vaultKey(user.id), snapshot); await deleteLocal(key); $("conflictDialog").close(); status("Bu cihazdaki kopya seçildi · eşitleme bekliyor", "pending"); if (navigator.onLine) await syncNow(); } else { const downgradeWarning = await detectSecurityDowngrade(user.id, remote); if (downgradeWarning) { const accepted = await askConfirm(downgradeWarning + " Yine de Turso kopyasına geçilsin mi?", { title: "Güvenlik uyarısı (downgrade / rollback)", okText: "Yine de kullan", danger: true }); if (!accepted) return; } await putLocal("conflict-local:" + user.id + ":" + Date.now(), local); const opened = await decryptVaultWithSecretKeyPrompt(user.username, remote.payload, masterPassword, remote.salt); vault = opened.vault; if (opened.secretKey) await putLocal(secretKeyStorageName(user.username), opened.secretKey); else await deleteLocal(secretKeyStorageName(user.username)); snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false }; const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, snapshot, masterPassword, opened.secretKey); if (upgraded.upgraded) snapshot = upgraded.snapshot; await putLocal(vaultKey(user.id), snapshot); if (!snapshot.pending) await recordSecurityState(user.id, snapshot, !!downgradeWarning); await deleteLocal(key); $("conflictDialog").close(); renderGroups(); renderEntries(); showDetails(null); status(snapshot.pending ? "Eski kasa biçimi yükseltiliyor" : "Turso kopyası seçildi · revizyon " + remote.revision); if (snapshot.pending && navigator.onLine) await syncNow(); } }
async function beginPairing() { const username = $("loginUser").value; if (!username) return; try { const device = await getOrCreateDeviceKey(username); const pairing = await api("/api/device/pair", { method: "POST", body: JSON.stringify({ username, deviceId: device.deviceId, publicKey: device.publicKey, deviceName: $("pairDeviceName").value.trim() || "Yeni tarayıcı" }) }); pairingRequest = { username, requestId: pairing.requestId, expiresAt: pairing.expiresAt }; $("pairingCode").textContent = pairing.code; $("pairingCodeBox").classList.remove("hidden"); $("pairingStatus").textContent = "Kodu onaylı cihazdaki Cihazlar ekranına gir. 10 dakika içinde onay bekleniyor…"; clearTimeout(pairingTimer); pollPairingStatus(); } catch (error) { $("pairingStatus").textContent = error.message; } }
async function pollPairingStatus() { if (!pairingRequest) return; try { const state = await api("/api/device/pairing-status", { method: "POST", body: JSON.stringify({ username: pairingRequest.username, requestId: pairingRequest.requestId }) }); if (state.approved) { $("pairingStatus").textContent = "Cihaz onaylandı. Şimdi giriş ekranında ana parolanla oturum aç."; pairingRequest = null; return; } if (state.expired || Date.now() > pairingRequest.expiresAt) { $("pairingStatus").textContent = "Kodun süresi doldu. Yeni kod oluştur."; pairingRequest = null; return; } } catch (error) { $("pairingStatus").textContent = "Onay durumu alınamadı; bağlantı yeniden denenecek."; } pairingTimer = setTimeout(pollPairingStatus, 3000); }
async function registerFirstDevice(event) { event.preventDefault(); const username = $("loginUser").value, password = $("loginPassword").value, setupCode = $("deviceSetupCode").value; if (!password) { $("firstDeviceMessage").textContent = "Önce ana parolanı giriş ekranına yaz."; return; } const submit = $("firstDeviceForm").querySelector("button[type=submit]"); submit.disabled = true; $("firstDeviceMessage").textContent = "İlk cihaz kaydediliyor…"; try { const device = await getOrCreateDeviceKey(username), proof = await signedDeviceChallenge(username, device, "bootstrap"), authFields = await prepareAuthFields(username, password); await api("/api/device/bootstrap", { method: "POST", body: JSON.stringify({ username, ...authFields, setupCode, deviceId: device.deviceId, publicKey: device.publicKey, deviceName: $("firstDeviceName").value.trim() || "İlk tarayıcı", challengeId: proof.challengeId, signature: proof.signature }) }); $("deviceSetupCode").value = ""; $("firstDeviceDialog").close(); await onlineLogin(username, password); $("loginPassword").value = ""; } catch (error) { $("firstDeviceMessage").textContent = error.message; } finally { submit.disabled = false; } }
async function renderDeviceList() { const result = await api("/api/devices"), list = $("deviceList"); list.replaceChildren(); for (const device of result.devices) { const row = document.createElement("div"); row.className = "device-row"; const name = document.createElement("strong"); name.textContent = device.name + (device.id === result.currentDeviceId ? " · Bu cihaz" : ""); const date = document.createElement("small"); date.textContent = "Eklendi: " + device.createdAt; row.append(name, date); if (device.id !== result.currentDeviceId) { const revoke = document.createElement("button"); revoke.type = "button"; revoke.className = "danger"; revoke.textContent = "İzni kaldır"; revoke.onclick = () => revokeApprovedDevice(device.id, device.name); row.append(revoke); } list.append(row); } if (!result.devices.length) list.textContent = "Onaylı cihaz bulunamadı."; }
async function openDeviceManager() { try { $("devicePairCode").value = ""; $("deviceAdminPassword").value = ""; $("deviceAdminMessage").textContent = ""; $("passkeyMessage").textContent = ""; await renderDeviceList(); await renderPasskeyList(); $("devicesDialog").showModal(); } catch (error) { toast(error.message); } }
function openPasswordChange() { $("passwordChangeForm").reset(); $("passwordChangeMessage").textContent = ""; $("passwordChangeDialog").showModal(); $("currentMasterPassword").focus(); }
async function exportEncryptedVault() {
  if (!snapshot) { toast("İndirilecek kasa sürümü yok."); return; }
  const exportData = { format: "kasa-encrypted-export-v1", exportedAt: new Date().toISOString(), account: user.username, revision: snapshot.revision, salt: snapshot.salt, payload: snapshot.payload };
  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob), link = document.createElement("a");
  link.href = url; link.download = `kasa-${user.username}-${new Date().toISOString().slice(0, 10)}.kasa`;
  document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  try { localStorage.setItem(lastExportKey(user.username), new Date().toISOString()); } catch {}
  toast("Şifreli kasa yedeği indirildi.");
}
async function importEncryptedVault(file) {
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) { toast("Yedek dosyası 2 MB sınırını aşıyor."); return; }
  if (syncing) { toast("Kasa eşitleniyor; birkaç saniye sonra tekrar dene."); return; }
  const oldKeyParts = keyParts, oldSecretKey = activeSecretKey;
  try {
    const data = JSON.parse(await file.text());
    if (data.format !== "kasa-encrypted-export-v1" || typeof data.salt !== "string" || typeof data.payload !== "string") throw new Error("Bu dosya desteklenen şifreli kasa yedeği değil.");
    if (data.payload.length > MAX_VAULT_PAYLOAD_LENGTH) throw new Error("Yedek dosyası 1.5 MB sunucu sınırını aşıyor.");
    const downgradeWarning = await detectSecurityDowngrade(user.id, { payload: data.payload, revision: Number.isSafeInteger(data.revision) ? data.revision : 0 });
    const opened = await decryptVaultWithSecretKeyPrompt(user.username, data.payload, masterPassword, data.salt, { keepActiveState: true, skipRemember: true });
    if (downgradeWarning) {
      if (!await askConfirm(downgradeWarning + " Yine de bu şifreli yedek içe aktarılsın mı?", { title: "Güvenlik uyarısı (downgrade / rollback)", okText: "Yine de içe aktar", danger: true })) {
        keyParts = oldKeyParts;
        activeSecretKey = oldSecretKey;
        return;
      }
    } else if (!await askConfirm("Bu şifreli yedeği bu cihazın aktif yerel kopyası yap? Turso ile çakışma varsa seçim ekranı açılır.", { title: "Şifreli yedek içe aktar", okText: "İçe aktar" })) {
      keyParts = oldKeyParts;
      activeSecretKey = oldSecretKey;
      return;
    }
    await putLocal("conflict-import:" + user.id + ":" + Date.now(), snapshot);
    activeSecretKey = opened.secretKey;
    const importedSnapshot = { salt: data.salt, payload: data.payload, revision: Number.isSafeInteger(data.revision) ? data.revision : 0, pending: true };
    vault = opened.vault;
    const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, importedSnapshot, masterPassword, opened.secretKey);
    snapshot = upgraded.upgraded ? upgraded.snapshot : importedSnapshot;
    await putLocal(vaultKey(user.id), snapshot);
    renderGroups(); renderEntries(); showDetails(null); status("Şifreli yedek içe aktarıldı · eşitleme bekliyor", "pending");
    if (navigator.onLine) await syncNow();
    if (!snapshot.pending) {
      if (opened.secretKey) await putLocal(secretKeyStorageName(user.username), opened.secretKey);
      else await deleteLocal(secretKeyStorageName(user.username));
    }
  } catch (error) {
    keyParts = oldKeyParts;
    activeSecretKey = oldSecretKey;
    toast(error.message);
  }
}
async function renderLocalBackups() {
  const localList = $("localBackupsList");
  if (!localList || !user) return;
  localList.replaceChildren();
  try {
    const backups = await listLocalBackups(user.id);
    if (!backups.length) { localList.textContent = "Bu tarayıcıda ek kurtarma yedeği yok."; return; }
    for (const item of backups) {
      const row = document.createElement("div"); row.className = "device-row";
      const title = document.createElement("strong"); title.textContent = item.label;
      const meta = [];
      if (item.envelope) meta.push(`v${item.envelope.version} · ${item.envelope.kdfIterations} tur${item.envelope.hasSecretKey ? " · 2SKD" : ""}`);
      if (Number.isSafeInteger(item.value.revision)) meta.push(`rev ${item.value.revision}`);
      if (item.sortTime) meta.push(formatDate(item.sortTime));
      const sub = document.createElement("small"); sub.textContent = meta.join(" · ");
      const dl = document.createElement("button"); dl.type = "button"; dl.className = "secondary"; dl.textContent = "İndir (.kasa)";
      dl.onclick = () => downloadLocalBackup(item);
      row.append(title, sub, dl); localList.append(row);
    }
  } catch {
    localList.textContent = "Yerel yedekler okunamadı.";
  }
}
async function openVaultHistory() {
  try {
    const result = await api("/api/vault/history"), list = $("historyList");
    list.replaceChildren();
    if (!result.history.length) { list.textContent = "Henüz sürüm geçmişi yok."; }
    else {
      for (const item of result.history) {
        const row = document.createElement("div"); row.className = "device-row";
        const title = document.createElement("strong"); title.textContent = "Sürüm " + item.revision;
        const date = document.createElement("small"); date.textContent = item.createdAt;
        const restore = document.createElement("button"); restore.type = "button"; restore.className = "secondary"; restore.textContent = "Görüntüle ve geri al";
        restore.onclick = () => restoreVaultHistory(item.revision);
        row.append(title, date, restore); list.append(row);
      }
    }
    await renderLocalBackups();
    $("historyDialog").showModal();
  } catch (error) {
    await renderLocalBackups();
    if ($("localBackupsList")?.children.length) $("historyDialog").showModal();
    toast(error.message);
  }
}
async function restoreVaultHistory(revision) {
  if (!user || !snapshot) return;
  if (syncing) { toast("Kasa eşitleniyor; birkaç saniye sonra tekrar dene."); return; }
  if (snapshot.pending) { toast("Geri almadan önce bekleyen yerel değişikliklerin eşitlenmesini bekle."); return; }
  if (!await askConfirm("Bu sürüm, mevcut kasa sürümünden daha eski olabilir. Mevcut kasa önce sürüm geçmişine saklanır. Bu sürümü geri almak istiyor musun?", { title: "Kasa sürümünü geri al", okText: "Geri al" })) return;
  const oldKeyParts = keyParts, oldSecretKey = activeSecretKey;
  const currentMeta = securitySnapshotFrom(snapshot);
  syncing = true; criticalOp = true;
  try {
    const result = await api("/api/vault/history/snapshot", { method: "POST", body: JSON.stringify({ revision }) });
    const targetMeta = securitySnapshotFrom(result.vault);
    const downgradeReasons = [];
    if (currentMeta && targetMeta) {
      if (targetMeta.version < currentMeta.version) downgradeReasons.push(`kasa sürümü v${currentMeta.version} → v${targetMeta.version}`);
      if (targetMeta.kdfIterations < currentMeta.kdfIterations) downgradeReasons.push(`KDF iterasyonu ${currentMeta.kdfIterations} → ${targetMeta.kdfIterations}`);
      if (currentMeta.hasSecretKey && !targetMeta.hasSecretKey) downgradeReasons.push("Secret Key (2SKD) koruması kaldırılacak");
    }
    const allowDisableSecretKey = !!(currentMeta && targetMeta && currentMeta.hasSecretKey && !targetMeta.hasSecretKey);
    if (downgradeReasons.length) {
      const ok = await askConfirm("Güvenlik düşürme uyarısı: " + downgradeReasons.join(", ") + ". Yine de bu sürüm geri alınsın mı?", { title: "Güvenlik düşürme onayı", okText: "Yine de geri al", danger: true });
      if (!ok) return;
    }
    const preview = await decryptVaultWithSecretKeyPrompt(user.username, result.vault.payload, masterPassword, result.vault.salt, { keepActiveState: true, skipRemember: true });
    const restore = await api("/api/vault/history/restore", { method: "POST", body: JSON.stringify({ revision, expectedRevision: snapshot.revision, ...(allowDisableSecretKey ? { allowDisableSecretKey: true } : {}) }) });
    activeSecretKey = preview.secretKey;
    if (preview.secretKey) await putLocal(secretKeyStorageName(user.username), preview.secretKey);
    else await deleteLocal(secretKeyStorageName(user.username));
    snapshot = { salt: restore.vault.salt, payload: restore.vault.payload, revision: restore.vault.revision, pending: false };
    vault = await decryptEnvelope(snapshot.payload, masterPassword, snapshot.salt, preview.secretKey);
    const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, snapshot, masterPassword, preview.secretKey);
    if (upgraded.upgraded) snapshot = upgraded.snapshot;
    await putLocal(vaultKey(user.id), snapshot);
    if (!snapshot.pending) await recordSecurityState(user.id, snapshot, downgradeReasons.length > 0);
    renderGroups(); renderEntries(); showDetails(null); $("historyDialog").close();
    status(snapshot.pending ? "Eski kasa biçimi yükseltiliyor" : "Sürüm " + revision + " geri alındı · revizyon " + snapshot.revision);
    if (snapshot.pending && navigator.onLine) setTimeout(syncNow, 100);
  } catch (error) {
    keyParts = oldKeyParts;
    activeSecretKey = oldSecretKey;
    toast(error.message);
  } finally {
    syncing = false;
    criticalOp = false;
    if (user) checkIdleLock();
  }
}
async function recoverAccount(event) {
  event.preventDefault();
  const username = $("recoveryUser").value, password = $("recoveryPassword").value, setupCode = $("recoverySetupCode").value;
  try {
    const authFields = await prepareAuthFields(username, password);
    await api("/api/account/recover", { method: "POST", body: JSON.stringify({ username, ...authFields, setupCode }) });
    $("recoveryDialog").close(); $("recoveryPassword").value = ""; $("recoverySetupCode").value = "";
    toast("Cihaz yetkileri ve passkey kayıtları sıfırlandı. Şimdi ilk cihazı yeniden kaydet.");
  } catch (error) { $("recoveryMessage").textContent = error.message; }
}
async function approvePairingCode() { const code = $("devicePairCode").value.trim(), password = $("deviceAdminPassword").value; if (!password) { $("deviceAdminMessage").textContent = "Onaylamak için ana parolanı gir."; return; } try { const authFields = await prepareAuthFields(user.username, password); const result = await api("/api/device/approve", { method: "POST", body: JSON.stringify({ code, ...authFields }) }); $("deviceAdminMessage").textContent = result.deviceName + " onaylandı."; $("devicePairCode").value = ""; $("deviceAdminPassword").value = ""; await renderDeviceList(); } catch (error) { $("deviceAdminMessage").textContent = error.message; } }
async function revokeApprovedDevice(deviceId, deviceName) { if (!await askConfirm(`${deviceName} cihazının erişimi kaldırılsın mı?`, { title: "Cihaz iznini kaldır", okText: "Kaldır", danger: true })) return; const password = $("deviceAdminPassword").value; if (!password) { $("deviceAdminMessage").textContent = "İzin kaldırmak için ana parolanı gir."; return; } try { const authFields = await prepareAuthFields(user.username, password); await api("/api/device/revoke", { method: "POST", body: JSON.stringify({ deviceId, ...authFields }) }); $("deviceAdminPassword").value = ""; $("deviceAdminMessage").textContent = "Cihaz izni kaldırıldı."; await renderDeviceList(); } catch (error) { $("deviceAdminMessage").textContent = error.message; } }
function closeApp() { clearTimeout(idleTimer); clearInterval(keepAliveTimer); keepAliveTimer = null; lastActivityAt = 0; lastRecoveryAt = null; criticalOp = false; remoteEmptyGuard = false; clearTimeout(pairingTimer); pairingRequest = null; clearTimeout(clipboardTimer); clipboardNonce += 1; if (totpTimer) { clearInterval(totpTimer); totpTimer = null; } if (secretKeyPromptResolver) finishSecretKeyPrompt(null); if (repromptResolver) finishReprompt(false); if (confirmResolver) finishConfirm(false); if (promptResolver) finishPrompt(null); lastPasskeyCount = null; pwnedResults = new Map(); pwnedStatus = ""; pwnedChecking = false; largeTypeSecret = ""; activeSecretKey = ""; pendingSecretKey = ""; emergencyKitDownloaded = false; $("recoveryAlertBanner").classList.add("hidden"); $("recoveryAlertText").textContent = ""; $("largeTypeValue").replaceChildren(); $("secretKeyValue").textContent = ""; $("promptSecretKeyInput").value = ""; $("repromptPassword").value = ""; $("repromptMessage").textContent = ""; $("passkeyName").value = ""; $("passkeyMessage").textContent = ""; $("passkeyList").replaceChildren(); $("secretKeyMessage").textContent = ""; $("secretKeyPromptMessage").textContent = ""; $("pairingCode").textContent = ""; $("pairingCodeBox").classList.add("hidden"); $("deviceAdminPassword").value = ""; $("deviceSetupCode").value = ""; if (window.kasaSyncTimer) clearInterval(window.kasaSyncTimer); for (const id of ["editorDialog", "generatorDialog", "largeTypeDialog", "entryHistoryDialog", "sessionsDialog", "conflictDialog", "devicesDialog", "passwordChangeDialog", "recoveryDialog", "historyDialog", "secretKeyDialog", "secretKeyPromptDialog", "repromptDialog", "confirmDialog", "promptDialog"]) if ($(id).open) $(id).close(); $("passwordChangeForm").reset(); $("recoveryForm").reset(); $("entryForm").reset(); $("password").type = "password"; $("toggleEditorPassword").textContent = "Göster"; $("editorStrength").classList.add("hidden"); $("generatedPassword").value = ""; $("searchInput").value = ""; $("clearSearch").classList.add("hidden"); $("emptyTrash").classList.add("hidden"); $("watchtowerBadge").classList.add("hidden"); $("sortSelect").value = "favorites"; $("accountName").textContent = ""; $("syncStatus").textContent = "Kilitli"; $("entries").replaceChildren(); $("groupList").replaceChildren(); $("categoryList").replaceChildren(); $("sessionList").replaceChildren(); $("auditList").replaceChildren(); $("entryHistoryList").replaceChildren(); $("localBackupsList").replaceChildren(); $("dynamicFields").replaceChildren(); $("customFieldsEditor").replaceChildren(); const details = $("details"), empty = document.createElement("div"); empty.className = "empty-details"; empty.textContent = "Bir kayıt seç veya yeni kayıt oluştur."; details.replaceChildren(empty); user = null; keyParts = null; snapshot = null; currentId = null; currentView = "all"; currentGroup = ""; currentCategory = ""; currentSort = "favorites"; masterPassword = ""; vault = { Entries: [], Groups: ["Kişisel"] }; $("appView").classList.add("hidden"); $("loginView").classList.remove("hidden"); $("loginPassword").value = ""; $("loginPassword").focus(); }
async function localOfflineLogin(username, password) { const cachedUser = await getLocal("user:" + username); if (!cachedUser) throw new Error("Bu cihazda çevrimdışı kasa bulunmuyor. İlk bağlantı için internet gerekir."); const offlineIterations = Number.isInteger(cachedUser.authIterations) && cachedUser.authIterations >= MIN_V2_ITERATIONS ? cachedUser.authIterations : ITERATIONS; const verifier = await derive(password, un64(cachedUser.authSalt, "Yerel parola doğrulama tuzu"), offlineIterations, 256); if (b64(verifier) !== cachedUser.authVerifier) throw new Error("Kullanıcı adı veya parola hatalı."); user = { username, id: cachedUser.userId }; masterPassword = password; lastRecoveryAt = null; const saved = await getLocal(vaultKey(user.id)); if (!saved) throw new Error("Bu cihazda açılabilecek kasa bulunmuyor."); snapshot = saved; const opened = await decryptVaultWithSecretKeyPrompt(username, saved.payload, password, saved.salt); vault = opened.vault; const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, saved, password, opened.secretKey); if (upgraded.upgraded) { snapshot = upgraded.snapshot; await putLocal(vaultKey(user.id), snapshot); } showApp(); status(snapshot.pending ? "Çevrimdışı · eşitleme bekliyor" : "Çevrimdışı · yerel kasa", "pending"); startSyncLoop(); }
async function cacheOfflineVerifier(password, authTag = "") { const profileSalt = randomBytes(16); const authVerifier = await derive(password, profileSalt, ITERATIONS, 256); await putLocal("user:" + user.username, { userId: user.id, authSalt: b64(profileSalt), authVerifier: b64(authVerifier), authIterations: ITERATIONS, authTag: authTag || "" }); }
async function onlineLogin(username, password) { const device = await getLocal(deviceKeyName(username)); if (!device?.privateKey) { const e = new Error("Bu tarayıcı henüz cihaz olarak onaylanmadı."); e.code = "DEVICE_UNAPPROVED"; throw e; } const proof = await signedDeviceChallenge(username, device, "login"); const authFields = await prepareAuthFields(username, password); const passkey = await requestPasskeyAssertion(username); const result = await api("/api/login", { method: "POST", body: JSON.stringify({ username, ...authFields, ...(passkey ? { passkey } : {}), deviceId: device.deviceId, challengeId: proof.challengeId, signature: proof.signature }) }); if (Number.isInteger(result.idleMinutes) && result.idleMinutes >= 1) serverIdleMinutes = result.idleMinutes; lastRecoveryAt = typeof result.lastRecoveryAt === "string" && result.lastRecoveryAt ? result.lastRecoveryAt : null; remoteEmptyGuard = false; user = { username: result.username, id: result.userId }; masterPassword = password; const cached = await getLocal("user:" + user.username); const needsVerifierRefresh = !cached || cached.userId !== user.id || cached.authIterations !== ITERATIONS || !cached.authTag || (result.authTag && cached.authTag !== result.authTag); if (needsVerifierRefresh) await cacheOfflineVerifier(password, result.authTag || ""); const local = await getLocal(vaultKey(user.id)); let remote;
  try { remote = (await api("/api/vault")).vault; } catch (err) { if (local) { snapshot = local; const opened = await decryptVaultWithSecretKeyPrompt(username, local.payload, password, local.salt); vault = opened.vault; showApp(); status("Turso erişilemiyor · yerel veri korundu", "pending"); startSyncLoop(); return; } throw err; }
  if (remote && local && local.pending) {
    let localOpened = null;
    try { localOpened = await decryptVaultWithSecretKeyPrompt(username, local.payload, password, local.salt); }
    catch {
      await putLocal(`unimported-vault:${user.id}:${Date.now()}`, { ...local, archivedAt: new Date().toISOString(), reason: "offline-copy-old-password" });
      snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false };
      const opened = await decryptVaultWithSecretKeyPrompt(username, remote.payload, password, remote.salt);
      vault = opened.vault;
      const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, snapshot, password, opened.secretKey);
      if (upgraded.upgraded) snapshot = upgraded.snapshot;
      await putLocal(vaultKey(user.id), snapshot);
      if (!snapshot.pending) await recordSecurityState(user.id, remote);
      showApp();
      status("Turso açıldı · eski parolalı yerel kopya yedeklendi", "conflict");
      toast("Bu cihazdaki bekleyen kopya eski parolayla şifreliydi; Sürüm Geçmişi → Yerel Yedekler bölümüne güvenle arşivlendi.");
      startSyncLoop();
      return;
    }
    snapshot = local; vault = localOpened.vault; const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, local, password, localOpened.secretKey); if (upgraded.upgraded) { snapshot = upgraded.snapshot; await putLocal(vaultKey(user.id), snapshot); } showApp();
    if (remote.revision === local.revision && remote.salt === local.salt && remote.payload === local.payload) { snapshot.pending = false; await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, remote); status("Turso ile eşitlendi · revizyon " + remote.revision); }
    else if (remote.revision === local.revision) await syncNow();
    else { await putLocal("conflict:" + user.id, remote); status("Eşitleme çakışması · iki kopya korundu", "conflict"); toast("Bulut ve yerel kasa farklı. İkisi de korundu."); }
  } else if (remote) {
    const downgradeWarning = await detectSecurityDowngrade(user.id, remote);
    if (downgradeWarning && local) {
      let opened = null;
      try { opened = await decryptVaultWithSecretKeyPrompt(username, local.payload, password, local.salt); } catch {}
      if (opened) {
        await putLocal("conflict:" + user.id, remote);
        snapshot = local;
        vault = opened.vault;
        showApp();
        status(downgradeWarning, "conflict");
        toast(downgradeWarning);
      } else {
        await putLocal(`unimported-vault:${user.id}:${Date.now()}`, { ...local, archivedAt: new Date().toISOString(), reason: "offline-copy-old-password" });
        snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false };
        const remoteOpened = await decryptVaultWithSecretKeyPrompt(username, remote.payload, password, remote.salt);
        vault = remoteOpened.vault;
        await putLocal(vaultKey(user.id), snapshot);
        showApp();
        status(downgradeWarning, "conflict");
        toast(downgradeWarning + " Eski parolalı yerel kopya yerel yedeklere arşivlendi.");
      }
    } else {
      snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false };
      const opened = await decryptVaultWithSecretKeyPrompt(username, remote.payload, password, remote.salt);
      vault = opened.vault;
      const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, snapshot, password, opened.secretKey);
      if (upgraded.upgraded) snapshot = upgraded.snapshot;
      await putLocal(vaultKey(user.id), snapshot);
      if (!downgradeWarning) await recordSecurityState(user.id, remote);
      showApp();
      if (downgradeWarning) { status(downgradeWarning, "conflict"); toast(downgradeWarning); }
      else if (snapshot.pending) await syncNow();
      else status("Turso doğrulandı · revizyon " + remote.revision);
    }
  }
  else {
    if (local) {
      const createEmpty = await askConfirm("Sunucuda bu hesap için kasa kaydı bulunamadı ama bu cihazda kayıtlı bir kasa var. Yanlış/boş veritabanı bağlı olabilir. Mevcut yerel kopyayı arşivleyip boş bir kasa başlatmak istiyor musun? (Vazgeç dersen yerel kopyan korunur ve Turso’ya boş kasa yazılmaz.)", { title: "Uyarı: Sunucu kasası boş görünüyor", okText: "Boş kasa başlat", danger: true });
      if (!createEmpty) {
        remoteEmptyGuard = true;
        snapshot = local;
        const opened = await decryptVaultWithSecretKeyPrompt(username, local.payload, password, local.salt);
        vault = opened.vault;
        showApp();
        status("Sunucu kasası boş · yerel kopya korundu", "conflict");
        toast("Yerel kasa korundu; sunucuya boş kasa yazılmadı.");
        return;
      }
      const existingBackups = await listLocalBackups(user.id).catch(() => []);
      const alreadyArchived = existingBackups.some(b => b.value?.salt === local.salt && b.value?.payload === local.payload);
      if (!alreadyArchived) await putLocal(`unimported-vault:${user.id}:${Date.now()}`, { ...local, archivedAt: new Date().toISOString(), reason: "remote-vault-missing" });
      await deleteLocal(secretKeyStorageName(user.username));
    }
    activeSecretKey = ""; vault = { Entries: [], Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] }; const salt = b64(randomBytes(16)); await deriveV3VaultKey(password, salt, ITERATIONS, ""); const payload = await encryptVault(password, salt); await verifyPayloadWithCurrentKeys(payload, vault, salt); snapshot = { salt, payload, revision: 0, pending: true }; await putLocal(vaultKey(user.id), snapshot); showApp(); if (local) toast("Önceki yerel kasa Sürüm Geçmişi → Yerel Yedekler altına arşivlendi."); await syncNow();
  }
  startSyncLoop();
}
async function applyPasswordChangeLocally(password, salt, payload, revision, authTag = "") {
  masterPassword = password;
  snapshot = { salt, payload, revision, pending: false };
  try { await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, snapshot); await cacheOfflineVerifier(password, authTag); return null; }
  catch (error) {
    try { await deleteLocal("user:" + user.username); }
    catch (cleanupError) { return new Error(error.message + " Yerel çevrimdışı doğrulama kaydı da temizlenemedi: " + cleanupError.message); }
    return error;
  }
}
async function changeMasterPassword(event) {
  event.preventDefault();
  const currentPassword = $("currentMasterPassword").value, newPassword = $("newMasterPassword").value, confirmation = $("confirmMasterPassword").value, button = $("submitPasswordChange");
  if (!navigator.onLine) { $("passwordChangeMessage").textContent = "Parola değiştirmek için internet bağlantısı gerekir."; return; }
  if (syncing) { $("passwordChangeMessage").textContent = "Kasa eşitleniyor; birkaç saniye sonra tekrar dene."; return; }
  if (snapshot.pending) { $("passwordChangeMessage").textContent = "Önce kasanın Turso ile eşitlenmesini bekle."; return; }
  if (newPassword !== confirmation) { $("passwordChangeMessage").textContent = "Yeni parolalar eşleşmiyor."; return; }
  if (newPassword.length < 12) { $("passwordChangeMessage").textContent = "Yeni parola en az 12 karakter olmalı."; return; }
  if (newPassword === currentPassword) { $("passwordChangeMessage").textContent = "Yeni parola mevcut paroladan farklı olmalı."; return; }
  const oldPassword = masterPassword, oldSnapshot = snapshot, oldInfo = inspectEnvelope(oldSnapshot.payload);
  const keepSecretKey = oldInfo?.version === 3 && oldInfo?.hasSecretKey ? activeSecretKey : "";
  if (oldInfo?.version === 3 && oldInfo?.hasSecretKey && !keepSecretKey) {
    $("passwordChangeMessage").textContent = "Secret Key bellekte bulunamadı; parola değiştirmeden önce yeniden giriş yap.";
    return;
  }
  let newSalt = "", newPayload = "", committed = false, sessionsRevoked = true, recoveryError = null, localError = null;
  button.disabled = true; syncing = true; criticalOp = true; $("passwordChangeMessage").textContent = "Kasa yeni parolayla şifreleniyor…";
  try {
    newSalt = b64(randomBytes(16));
    await deriveV3VaultKey(newPassword, newSalt, ITERATIONS, keepSecretKey);
    newPayload = await encryptVault(newPassword, newSalt);
    if (newPayload.length > MAX_VAULT_PAYLOAD_LENGTH) throw new Error("Kasa boyutu 1.5 MB sunucu sınırını aşıyor; önce büyük notları temizleyip tekrar dene.");
    await verifyPayloadWithCurrentKeys(newPayload, vault, newSalt);
    const currentAuth = await prepareAuthFields(user.username, currentPassword, true);
    const newAuthSalt = b64(randomBytes(16));
    const newAuthKey = await deriveAuthKeyV2(newPassword, newAuthSalt, ITERATIONS);
    const result = await api("/api/password/change", { method: "POST", body: JSON.stringify({ ...currentAuth, newAuthSalt, newAuthKey, clientIterations: ITERATIONS, salt: newSalt, payload: newPayload, expectedRevision: oldSnapshot.revision }) });
    committed = true;
    sessionsRevoked = result.sessionsRevoked !== false;
    localError = await applyPasswordChangeLocally(newPassword, newSalt, newPayload, result.revision, result.authTag || "");
  } catch (error) {
    if (!committed && newPayload && !(error.status >= 400 && error.status < 500) && error.status !== 503) {
      try {
        const remote = (await api("/api/vault")).vault;
        if (remote && remote.salt === newSalt && remote.payload === newPayload) {
          committed = true;
          localError = await applyPasswordChangeLocally(newPassword, newSalt, newPayload, remote.revision, "");
        } else if (!remote || remote.revision !== oldSnapshot.revision || remote.salt !== oldSnapshot.salt || remote.payload !== oldSnapshot.payload) recoveryError = new Error("Sunucudaki kasa ne eski ne de gönderilen yeni kopyayla eşleşiyor.");
      } catch (verificationError) { recoveryError = verificationError; }
    }
    if (!committed) {
      try {
        if (oldInfo?.version === 3) await deriveV3VaultKey(oldPassword, oldSnapshot.salt, oldInfo.kdfIterations || ITERATIONS, keepSecretKey);
        else await deriveVaultKey(oldPassword, oldSnapshot.salt, oldInfo?.kdfIterations || ITERATIONS);
      }
      catch (restoreError) { const text = "Parola değişikliği tamamlanamadı ve mevcut oturum anahtarı geri yüklenemedi: " + restoreError.message; logout(); message(text); return; }
      $("passwordChangeMessage").textContent = recoveryError ? "Parola değişikliğinin sunucuda tamamlanıp tamamlanmadığı doğrulanamadı. Oturumu kapatma; bağlantıdan sonra yeni parolayla giriş yapmayı dene. Ayrıntı: " + error.message + " / " + recoveryError.message : error.message;
    }
  } finally {
    button.disabled = false; syncing = false; criticalOp = false;
    $("currentMasterPassword").value = ""; $("newMasterPassword").value = ""; $("confirmMasterPassword").value = "";
    if (user) checkIdleLock();
  }
  if (committed) {
    $("passwordChangeDialog").close();
    status("Ana parola değiştirildi · revizyon " + snapshot.revision);
    if (localError) toast("Parola değişti; çevrimdışı kopya güncellenemedi. Yeniden çevrimiçi giriş yap.");
    else if (!sessionsRevoked) toast("Parola değişti, ancak diğer cihaz oturumları kapatılamadı; Oturumlar ekranından kontrol et.");
    else toast("Ana parola başarıyla değiştirildi.");
  }
}
async function doLogin(event) { event.preventDefault(); const name = $("loginUser").value, password = $("loginPassword").value; if (!password) return; const device = await getLocal(deviceKeyName(name)); if (!device?.privateKey) { message("Bu tarayıcı onaylı değil. Yeni cihazı eşleştir veya ilk cihaz kurulumunu yap."); return; } $("loginForm").querySelector("button[type=submit]").disabled = true; message("Cihaz doğrulanıyor…", false); try { await onlineLogin(name, password); $("loginPassword").value = ""; } catch (e) { if (e.status === 401 || e.status === 429 || e.code === "DEVICE_UNAPPROVED" || e.code === "PASSKEY_REQUIRED" || e.code === "PASSKEY_FAILED") { message(e.message); } else { try { await localOfflineLogin(name, password); $("loginPassword").value = ""; } catch (offlineError) { message(navigator.onLine ? e.message : offlineError.message); } } } finally { $("loginForm").querySelector("button[type=submit]").disabled = false; } }
async function persistVault() { if (!masterPassword) throw new Error("Oturum anahtarı yok; yeniden giriş yap."); const payload = await encryptVault(masterPassword, snapshot.salt); if (payload.length > MAX_VAULT_PAYLOAD_LENGTH) throw new Error("Kasa boyutu 1.5 MB sunucu sınırını aştı; büyük notları veya eski kayıtları temizleyip tekrar dene."); await verifyPayloadWithCurrentKeys(payload, vault, snapshot.salt); snapshot = { salt: snapshot.salt, payload, revision: snapshot.revision, pending: true }; await putLocal(vaultKey(user.id), snapshot); status("Yerel kayıt kaydedildi · eşitleme bekliyor", "pending"); renderEntries(); if (navigator.onLine) await syncNow(); }
async function mutateVault(work) {
  const prevVaultJson = JSON.stringify(vault);
  const prevCurrentId = currentId;
  const prevCurrentGroup = currentGroup;
  try {
    await work();
    await persistVault();
    return true;
  } catch (error) {
    vault = JSON.parse(prevVaultJson);
    currentId = prevCurrentId;
    currentGroup = prevCurrentGroup;
    renderGroups();
    renderEntries();
    toast("Değişiklik kaydedilemedi: " + error.message);
    return false;
  }
}
async function syncNow() { if (!user || !snapshot || syncing || !navigator.onLine || checkIdleLock()) return; syncing = true; try { const result = await api("/api/vault"); if (result.userId !== user.id) { logout(); message("Sunucu oturumu bu hesapla uyuşmuyor. Yeniden giriş yap."); return; } const remote = result.vault;
    if (!remote) {
      if (snapshot.revision > 0 || remoteEmptyGuard) {
        status("Sunucu kasası boş · yerel kopya korundu", "conflict");
        toast("Sunucu kasası boş görünüyor; yerel kopya korundu ve üzerine yazılmadı.");
        return;
      }
      const write = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: 0 }) }); snapshot = { ...snapshot, revision: write.current.revision, pending: false }; await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, snapshot); status("Turso doğrulandı · revizyon " + snapshot.revision); return;
    }
    if (snapshot.pending) {
      if (snapshot.forcePush) { const pushed = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: snapshot.revision }) }); const next = { ...snapshot, revision: pushed.current.revision, pending: false }; delete next.forcePush; snapshot = next; await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, snapshot); status("Bu cihazdaki kopya Turso’ya yazıldı · revizyon " + snapshot.revision); return; }
      if (remote.revision === snapshot.revision && remote.salt === snapshot.salt && remote.payload === snapshot.payload) { snapshot = { ...snapshot, pending: false }; await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, remote); status("Turso doğrulandı · revizyon " + remote.revision); return; }
      if (remote.revision !== snapshot.revision) { await putLocal("conflict:" + user.id, remote); status("Eşitleme çakışması · yerel veri korundu", "conflict"); toast("Bulut kopyası çakışma kaydı olarak saklandı."); setTimeout(showConflictPrompt, 0); return; }
      const pushed = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: snapshot.revision }) }); snapshot = { ...snapshot, revision: pushed.current.revision, pending: false }; await putLocal(vaultKey(user.id), snapshot); await recordSecurityState(user.id, snapshot); status("Turso yazımı doğrulandı · revizyon " + snapshot.revision); return;
    }
    const downgradeWarning = await detectSecurityDowngrade(user.id, remote);
    if (downgradeWarning) { await putLocal("conflict:" + user.id, remote); status(downgradeWarning, "conflict"); toast(downgradeWarning); setTimeout(showConflictPrompt, 0); return; }
    if (remote.revision > snapshot.revision) { const opened = await decryptVaultWithSecretKeyPrompt(user.username, remote.payload, masterPassword, remote.salt); vault = opened.vault; if (!opened.secretKey) await deleteLocal(secretKeyStorageName(user.username)); snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false }; const upgraded = await upgradeLegacySnapshotIfNeeded(user.id, snapshot, masterPassword, opened.secretKey); if (upgraded.upgraded) snapshot = upgraded.snapshot; await putLocal(vaultKey(user.id), snapshot); if (!snapshot.pending) await recordSecurityState(user.id, remote); renderGroups(); renderEntries(); showDetails(null); status(snapshot.pending ? "Eski kasa biçimi yükseltiliyor" : "Turso’dan güncellendi · revizyon " + remote.revision); if (snapshot.pending) setTimeout(syncNow, 100); }
    else if (remote.revision === snapshot.revision && remote.payload === snapshot.payload) { await recordSecurityState(user.id, remote); status("Turso doğrulandı · revizyon " + remote.revision); }
    else if (remote.revision === snapshot.revision && remote.payload !== snapshot.payload) { await putLocal("conflict:" + user.id, remote); status("Aynı revizyonda farklı kasa içeriği algılandı · yerel veri korundu", "conflict"); toast("Sunucu aynı revizyonda farklı bir kopya döndürdü; iki kopya da korundu."); setTimeout(showConflictPrompt, 0); }
    else if (remote.revision < snapshot.revision) { await putLocal("conflict:" + user.id, remote); status("Turso eski sürüm döndürdü · yerel veri korundu", "conflict"); setTimeout(showConflictPrompt, 0); }
  } catch (e) {
    if (e.status === 401) { logout(); message("Oturum sona erdi veya bu cihazın izni kaldırıldı. Yeniden giriş yap."); }
    else if (e.status === 409 && e.body?.conflict && e.body?.current) { await putLocal("conflict:" + user.id, e.body.current); status("Eşitleme çakışması · yerel veri korundu", "conflict"); toast("Bulut kopyası bu sırada değişti. İkisi de korundu."); setTimeout(showConflictPrompt, 0); }
    else if (e.status === 409) {
      if (snapshot?.forcePush) { const cleaned = { ...snapshot }; delete cleaned.forcePush; snapshot = cleaned; await putLocal(vaultKey(user.id), snapshot); }
      status(e.message, "conflict"); toast(e.message);
    }
    else status(navigator.onLine ? "Eşitleme hatası · yerel veri korundu" : "Çevrimdışı · eşitleme bekliyor", "pending");
  } finally { syncing = false; } }
function startSyncLoop() { if (window.kasaSyncTimer) clearInterval(window.kasaSyncTimer); window.kasaSyncTimer = setInterval(syncNow, 30000); }
const PASSPHRASE_WORDS = [
  "ada", "agac", "akil", "alan", "alev", "altin", "anlam", "aras", "arma", "aslan",
  "atlas", "ayna", "bahar", "bakir", "balik", "baris", "basak", "bilet", "bilgi", "bina",
  "bora", "bulut", "burak", "cadde", "cam", "canak", "cicek", "cizgi", "dag", "dalga",
  "damla", "defne", "demir", "deniz", "dere", "derya", "deve", "dilek", "doga", "dolap",
  "dost", "duman", "duvar", "ekin", "elma", "emre", "erik", "eski", "eylul", "fener",
  "fidan", "firtina", "gece", "gemi", "gok", "golge", "gulen", "gumus", "gunes", "harita",
  "havuz", "hayal", "hedef", "hikaye", "hurma", "ilkbahar", "incir", "ipek", "irmak", "isik",
  "kalem", "kale", "kanal", "kapi", "kara", "kardes", "kargo", "kasa", "kaya", "kedi",
  "kemer", "kent", "keyif", "kilic", "kiraz", "kitap", "koltuk", "komur", "konak", "kopru",
  "kumsal", "kusak", "kuyu", "lale", "liman", "limon", "mavi", "melek", "mercan", "mevsim",
  "mektup", "meyve", "miras", "muz", "narin", "nefes", "nehir", "nisan", "nokta", "odun",
  "okul", "orman", "oyun", "palmiye", "pamuk", "park", "pencere", "perde", "pinar", "pusula",
  "radyo", "renk", "rota", "ruzgar", "sabah", "sahil", "salon", "sanat", "sarma", "sehir",
  "selale", "sepet", "serin", "sesli", "sevgi", "sifre", "simsek", "sokak", "sonuc", "sulama",
  "tahta", "takim", "tarla", "tas", "tepe", "tren", "tohum", "toprak", "turku", "ucak",
  "ufuk", "ulke", "umut", "vadi", "vapur", "yayla", "yazgi", "yelken", "yesil", "yildiz",
  "yolcu", "yonca", "yuva", "zaman", "zeytin", "zincir", "zumrut", "amber", "badem", "ceviz"
];

function parseTags(raw) {
  if (typeof raw !== "string") return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(",")) {
    const clean = part.trim().slice(0, 40);
    if (!clean) continue;
    const key = clean.toLocaleLowerCase("tr-TR");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(clean);
    if (out.length >= 12) break;
  }
  return out;
}

function isSafeExternalUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
  } catch {
    return null;
  }
}

function matchesSearchQuery(entry, rawQuery) {
  const trimmed = (rawQuery || "").trim().toLocaleLowerCase("tr-TR");
  if (!trimmed) return true;
  const typeMeta = ENTRY_TYPES[entry.Type] || ENTRY_TYPES.login;
  const fieldValues = entry.Fields && typeof entry.Fields === "object"
    ? Object.entries(entry.Fields).filter(([k]) => !SECRET_FIELD_KEYS.has(k)).map(([, v]) => v)
    : [];
  const customLabels = Array.isArray(entry.CustomFields) ? entry.CustomFields.map(f => f.label) : [];
  const haystack = [
    typeMeta.label,
    entry.Title,
    entry.Username,
    entry.Url,
    entry.Group,
    entry.Notes,
    ...fieldValues,
    ...customLabels,
    ...(Array.isArray(entry.Tags) ? entry.Tags : [])
  ].join(" ").toLocaleLowerCase("tr-TR");
  const terms = [];
  const re = /"([^"]+)"|(\S+)/g;
  let match;
  while ((match = re.exec(trimmed))) {
    const term = (match[1] || match[2] || "").trim();
    if (term) terms.push(term);
  }
  return terms.every(term => haystack.includes(term));
}

function sortEntries(rows, mode) {
  const copy = rows.slice();
  if (mode === "title") {
    return copy.sort((a, b) => (a.Title || "").localeCompare(b.Title || "", "tr-TR"));
  }
  if (mode === "updated") {
    return copy.sort((a, b) => String(b.UpdatedAt || b.CreatedAt || "").localeCompare(String(a.UpdatedAt || a.CreatedAt || "")));
  }
  return copy.sort((a, b) => {
    const fav = Number(!!b.Favorite) - Number(!!a.Favorite);
    if (fav !== 0) return fav;
    return (a.Title || "").localeCompare(b.Title || "", "tr-TR");
  });
}

function estimatePasswordStrength(password) {
  const value = typeof password === "string" ? password : "";
  if (!value) return { level: "weak", label: "Parola yok", bits: 0, percent: 0 };
  let charset = 0;
  if (/[a-z]/.test(value)) charset += 26;
  if (/[A-Z]/.test(value)) charset += 26;
  if (/[0-9]/.test(value)) charset += 10;
  if (/[^A-Za-z0-9]/.test(value)) charset += 32;
  const unique = new Set(value).size;
  const rawBits = charset > 0 ? value.length * Math.log2(charset) : 0;
  const diversityFactor = Math.min(1, unique / Math.min(value.length, 16) + 0.25);
  const bits = Math.round(rawBits * diversityFactor);
  if (bits < 40 || value.length < 8) return { level: "weak", label: `Zayıf (~${bits} bit)`, bits, percent: 25 };
  if (bits < 60) return { level: "fair", label: `Orta (~${bits} bit)`, bits, percent: 50 };
  if (bits < 85) return { level: "good", label: `İyi (~${bits} bit)`, bits, percent: 75 };
  return { level: "strong", label: `Güçlü (~${bits} bit)`, bits, percent: 100 };
}

const ENTRY_TYPES = {
  login: { label: "Giriş", icon: "🔑", fields: [] },
  card: {
    label: "Kredi Kartı", icon: "💳",
    fields: [
      { key: "cardholder", label: "Kart sahibi", placeholder: "Ad Soyad" },
      { key: "number", label: "Kart numarası", secret: true, placeholder: "•••• •••• •••• ••••" },
      { key: "expiry", label: "Son kullanma (AA/YY)", placeholder: "08/28" },
      { key: "cvv", label: "CVV / CVC", secret: true, placeholder: "•••" },
      { key: "pin", label: "PIN", secret: true, placeholder: "••••" }
    ]
  },
  bank: {
    label: "Banka Hesabı", icon: "🏦",
    fields: [
      { key: "bankName", label: "Banka adı", placeholder: "Örn. Ziraat" },
      { key: "accountHolder", label: "Hesap sahibi" },
      { key: "iban", label: "IBAN", placeholder: "TR..." },
      { key: "accountNumber", label: "Hesap no", secret: true },
      { key: "swift", label: "SWIFT / BIC" }
    ]
  },
  identity: {
    label: "Kimlik / Adres", icon: "🪪",
    fields: [
      { key: "fullName", label: "Ad Soyad" },
      { key: "nationalId", label: "Kimlik / Pasaport no", secret: true },
      { key: "email", label: "E-posta" },
      { key: "phone", label: "Telefon" },
      { key: "address", label: "Adres", multiline: true },
      { key: "expiry", label: "Geçerlilik tarihi (YYYY-AA-GG)", placeholder: "2030-05-12" }
    ]
  },
  note: { label: "Güvenli Not", icon: "📝", fields: [] },
  api: {
    label: "API Anahtarı", icon: "⚙",
    fields: [
      { key: "endpoint", label: "Uç nokta / Host", placeholder: "https://api.example.com" },
      { key: "apiKey", label: "API anahtarı / Key ID", secret: true },
      { key: "secret", label: "Secret / Token", secret: true },
      { key: "expiry", label: "Bitiş tarihi (YYYY-AA-GG)" }
    ]
  },
  ssh: {
    label: "SSH Anahtarı", icon: "⌘",
    fields: [
      { key: "host", label: "Sunucu / Kullanıcı", placeholder: "user@host" },
      { key: "publicKey", label: "Açık anahtar (Public Key)", multiline: true },
      { key: "privateKey", label: "Özel anahtar (Private Key)", secret: true, multiline: true },
      { key: "passphrase", label: "Parola cümlesi", secret: true }
    ]
  },
  license: {
    label: "Yazılım Lisansı", icon: "⚿",
    fields: [
      { key: "licenseKey", label: "Lisans anahtarı", secret: true },
      { key: "licensedTo", label: "Lisans sahibi / e-posta" },
      { key: "version", label: "Sürüm" },
      { key: "expiry", label: "Yenileme / Bitiş (YYYY-AA-GG)" }
    ]
  },
  wifi: {
    label: "Wi-Fi", icon: "◔",
    fields: [
      { key: "ssid", label: "Ağ adı (SSID)" },
      { key: "security", label: "Güvenlik türü", placeholder: "WPA2 / WPA3" },
      { key: "password", label: "Ağ parolası", secret: true }
    ]
  }
};

const SECRET_FIELD_KEYS = new Set(
  Object.values(ENTRY_TYPES).flatMap(t => t.fields.filter(f => f.secret).map(f => f.key))
);

function decodeBase32(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = String(input || "").toUpperCase().replace(/[\s=-]+/g, "");
  if (!cleaned) return new Uint8Array(0);
  let bits = 0, value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error("Geçersiz Base32 karakteri.");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function parseTotpConfig(raw) {
  const text = typeof raw === "string" ? raw.trim() : "";
  if (!text) return null;
  if (text.toLowerCase().startsWith("otpauth://")) {
    const parsed = new URL(text);
    if (parsed.protocol !== "otpauth:" || parsed.hostname.toLowerCase() !== "totp") {
      throw new Error("Yalnızca otpauth://totp destekleniyor.");
    }
    const secret = parsed.searchParams.get("secret") || "";
    const algRaw = (parsed.searchParams.get("algorithm") || "SHA1").toUpperCase();
    const algorithm = algRaw === "SHA256" ? "SHA-256" : algRaw === "SHA512" ? "SHA-512" : "SHA-1";
    const digitsNum = Number(parsed.searchParams.get("digits") || 6);
    const digits = digitsNum >= 6 && digitsNum <= 8 ? digitsNum : 6;
    const periodNum = Number(parsed.searchParams.get("period") || 30);
    const period = periodNum >= 15 && periodNum <= 120 ? periodNum : 30;
    const keyBytes = decodeBase32(secret);
    if (!keyBytes.length) throw new Error("TOTP gizli anahtarı boş.");
    return { keyBytes, algorithm, digits, period };
  }
  const keyBytes = decodeBase32(text);
  if (!keyBytes.length) throw new Error("TOTP gizli anahtarı boş.");
  return { keyBytes, algorithm: "SHA-1", digits: 6, period: 30 };
}

async function generateTotpCode(raw, nowMs = Date.now()) {
  const cfg = parseTotpConfig(raw);
  if (!cfg) return null;
  const epochSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSec / cfg.period);
  const remaining = cfg.period - (epochSec % cfg.period);
  const msg = new Uint8Array(8);
  let tmp = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = tmp & 0xff; tmp = Math.floor(tmp / 256); }
  const key = await crypto.subtle.importKey("raw", cfg.keyBytes, { name: "HMAC", hash: cfg.algorithm }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary = ((sig[offset] & 0x7f) << 24) | ((sig[offset + 1] & 0xff) << 16) | ((sig[offset + 2] & 0xff) << 8) | (sig[offset + 3] & 0xff);
  const code = String(binary % Math.pow(10, cfg.digits)).padStart(cfg.digits, "0");
  return { code, remaining, period: cfg.period, digits: cfg.digits };
}

function parseExpiryDate(value) {
  const raw = typeof value === "string" ? value.trim() : "";
  if (!raw) return null;
  let match = /^(\d{2})\/(\d{2}|\d{4})$/.exec(raw);
  if (match) {
    const month = Number(match[1]);
    const year = match[2].length === 2 ? 2000 + Number(match[2]) : Number(match[2]);
    if (month >= 1 && month <= 12) return new Date(Date.UTC(year, month, 0, 23, 59, 59));
  }
  match = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/.exec(raw);
  if (match) {
    const year = Number(match[1]), month = Number(match[2]);
    if (month >= 1 && month <= 12) {
      return match[3]
        ? new Date(Date.UTC(year, month - 1, Number(match[3]), 23, 59, 59))
        : new Date(Date.UTC(year, month, 0, 23, 59, 59));
    }
  }
  return null;
}

function analyzeWatchtower(entries, nowMs = Date.now()) {
  const active = (Array.isArray(entries) ? entries : []).filter(e => !e.DeletedAt && !e.Archived);
  const weak = [];
  const unsecured = [];
  const missingTotp = [];
  const expiring = [];
  const passwordBuckets = new Map();
  const duplicateBuckets = new Map();
  const soonMs = nowMs + 30 * 24 * 60 * 60 * 1000;

  for (const entry of active) {
    const type = entry.Type || "login";
    if (type === "login" && entry.Password) {
      const strength = estimatePasswordStrength(entry.Password);
      if (strength.level === "weak") weak.push({ entry, reason: strength.label });
      const list = passwordBuckets.get(entry.Password) || [];
      list.push(entry);
      passwordBuckets.set(entry.Password, list);
    }
    if (type === "login" && typeof entry.Url === "string" && /^http:\/\//i.test(entry.Url.trim())) {
      unsecured.push({ entry, reason: "Şifresiz http:// adresi" });
    }
    if (type === "login" && entry.Password && entry.Url && !entry.Totp) {
      missingTotp.push({ entry, reason: "2FA / TOTP tanımlı değil" });
    }
    const expRaw = entry.Fields?.expiry;
    if (expRaw) {
      const expDate = parseExpiryDate(expRaw);
      if (expDate && expDate.getTime() <= soonMs) {
        const expired = expDate.getTime() < nowMs;
        expiring.push({ entry, reason: expired ? `Süresi doldu (${expRaw})` : `Yakında dolacak (${expRaw})` });
      }
    }
    const dupKey = `${type}|${(entry.Title || "").trim().toLocaleLowerCase("tr-TR")}|${(entry.Username || "").trim().toLocaleLowerCase("tr-TR")}|${(entry.Url || "").trim().toLocaleLowerCase("tr-TR")}`;
    const dups = duplicateBuckets.get(dupKey) || [];
    dups.push(entry);
    duplicateBuckets.set(dupKey, dups);
  }

  const reusedGroups = Array.from(passwordBuckets.values()).filter(group => group.length > 1);
  const duplicates = Array.from(duplicateBuckets.values()).filter(group => group.length > 1);
  const totalIssues = weak.length + reusedGroups.length + unsecured.length + expiring.length + duplicates.length;
  const penalty = weak.length * 14 + reusedGroups.length * 12 + unsecured.length * 8 + expiring.length * 6 + duplicates.length * 4 + Math.min(12, missingTotp.length * 2);
  const score = active.length ? Math.max(0, Math.min(100, 100 - penalty)) : 100;
  return { score, totalEntries: active.length, totalIssues, weak, reusedGroups, unsecured, missingTotp, expiring, duplicates };
}

function entrySnapshotForHistory(entry) {
  return {
    SavedAt: new Date().toISOString(),
    Type: entry.Type || "login",
    Title: entry.Title || "",
    Username: entry.Username || "",
    Password: entry.Password || "",
    Url: entry.Url || "",
    Totp: entry.Totp || "",
    Group: entry.Group || "",
    Tags: Array.isArray(entry.Tags) ? entry.Tags.slice() : [],
    Fields: entry.Fields && typeof entry.Fields === "object" ? { ...entry.Fields } : {},
    CustomFields: Array.isArray(entry.CustomFields) ? entry.CustomFields.map(f => ({ ...f })) : [],
    Notes: entry.Notes || ""
  };
}

function pushEntryHistory(previous, next) {
  const existing = Array.isArray(previous?.History) ? previous.History.slice() : [];
  if (!previous) return existing;
  const changed = ["Type", "Title", "Username", "Password", "Url", "Totp", "Group", "Notes"].some(k => (previous[k] || "") !== (next[k] || ""))
    || JSON.stringify(previous.Fields || {}) !== JSON.stringify(next.Fields || {})
    || JSON.stringify(previous.CustomFields || []) !== JSON.stringify(next.CustomFields || [])
    || JSON.stringify(previous.Tags || []) !== JSON.stringify(next.Tags || []);
  if (!changed) return existing;
  existing.unshift(entrySnapshotForHistory(previous));
  return existing.slice(0, 10);
}

function parseCsvRows(text) {
  const rows = [];
  let row = [], cell = "", inQuotes = false;
  const src = String(text || "").replace(/^\uFEFF/, "");
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === "\"" && src[i + 1] === "\"") { cell += "\""; i++; }
      else if (ch === "\"") inQuotes = false;
      else cell += ch;
    } else if (ch === "\"") {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cell); cell = "";
    } else if (ch === "\n") {
      row.push(cell); if (row.some(c => c.length)) rows.push(row); row = []; cell = "";
    } else if (ch !== "\r") {
      cell += ch;
    }
  }
  row.push(cell);
  if (row.some(c => c.length)) rows.push(row);
  return rows;
}

function parseExternalImport(filename, content, defaultGroup = "Kişisel") {
  const MAX_EXTERNAL_IMPORT_ITEMS = 5000;
  const now = new Date().toISOString();
  const isJson = /\.json$/i.test(filename) || String(content || "").trim().startsWith("{");
  const imported = [];
  if (isJson) {
    const data = JSON.parse(content);
    if (!Array.isArray(data.items)) throw new Error("Desteklenen Bitwarden JSON biçimi bulunamadı.");
    if (data.items.length > MAX_EXTERNAL_IMPORT_ITEMS) throw new Error(`En fazla ${MAX_EXTERNAL_IMPORT_ITEMS} kayıt tek seferde içe aktarılabilir.`);
    const folders = new Map((Array.isArray(data.folders) ? data.folders : []).map(f => [f.id, f.name]));
    for (const item of data.items) {
      if (!item || typeof item !== "object") continue;
      const bwType = Number(item.type);
      let type = "note", fields = {}, username = "", password = "", url = "", totp = "";
      if (bwType === 1 && item.login) {
        type = "login";
        username = item.login.username || "";
        password = item.login.password || "";
        url = item.login.uris?.[0]?.uri || "";
        totp = item.login.totp || "";
      } else if (bwType === 3 && item.card) {
        type = "card";
        fields = {
          cardholder: item.card.cardholderName || "",
          number: item.card.number || "",
          expiry: item.card.expMonth && item.card.expYear ? `${String(item.card.expMonth).padStart(2, "0")}/${String(item.card.expYear).slice(-2)}` : "",
          cvv: item.card.code || ""
        };
      } else if (bwType === 4 && item.identity) {
        type = "identity";
        fields = {
          fullName: [item.identity.firstName, item.identity.lastName].filter(Boolean).join(" "),
          email: item.identity.email || "",
          phone: item.identity.phone || "",
          address: [item.identity.address1, item.identity.city, item.identity.country].filter(Boolean).join(", ")
        };
      }
      const customFields = Array.isArray(item.fields)
        ? item.fields.filter(f => f && f.name).slice(0, 50).map(f => ({ label: String(f.name).slice(0, 80), value: String(f.value || "").slice(0, 4096), secret: Number(f.type) === 1 }))
        : [];
      const groupName = String((item.folderId && folders.get(item.folderId)) || defaultGroup).trim().slice(0, 64) || defaultGroup;
      imported.push({
        Id: crypto.randomUUID(),
        Type: type,
        Title: String(item.name || "Adsız kayıt").slice(0, 160),
        Username: String(username).slice(0, 320),
        Password: String(password).slice(0, 4096),
        Url: String(url).slice(0, 2048),
        Totp: String(totp).slice(0, 1024),
        Notes: String(item.notes || "").slice(0, 12000),
        Group: groupName,
        Fields: fields,
        CustomFields: customFields,
        Tags: [],
        History: [],
        Favorite: !!item.favorite,
        Archived: false,
        DeletedAt: null,
        CreatedAt: now,
        UpdatedAt: now,
        PasswordChangedAt: password ? now : null
      });
    }
    return imported;
  }
  const rows = parseCsvRows(content);
  if (rows.length < 2) throw new Error("CSV dosyasında aktarılacak satır bulunamadı.");
  if (rows.length - 1 > MAX_EXTERNAL_IMPORT_ITEMS) throw new Error(`En fazla ${MAX_EXTERNAL_IMPORT_ITEMS} kayıt tek seferde içe aktarılabilir.`);
  const headers = rows[0].map(h => h.trim().toLowerCase());
  const pick = (r, names) => {
    for (const name of names) {
      const idx = headers.indexOf(name);
      if (idx >= 0 && r[idx] !== undefined && r[idx] !== "") return r[idx];
    }
    return "";
  };
  for (const r of rows.slice(1)) {
    const title = pick(r, ["title", "name", "başlık"]).trim();
    const username = pick(r, ["username", "login_username", "user", "kullanıcı adı"]).slice(0, 320);
    const password = pick(r, ["password", "login_password", "parola"]).slice(0, 4096);
    const url = pick(r, ["url", "login_uri", "website", "web adresi"]).slice(0, 2048);
    const notes = pick(r, ["notes", "note", "notlar"]).slice(0, 12000);
    const totp = pick(r, ["login_totp", "totp", "otp", "2fa"]).slice(0, 1024);
    const group = String(pick(r, ["folder", "group", "grup"]) || defaultGroup).trim().slice(0, 64) || defaultGroup;
    if (!title && !url && !username) continue;
    imported.push({
      Id: crypto.randomUUID(),
      Type: "login",
      Title: (title || url || "Adsız kayıt").slice(0, 160),
      Username: username,
      Password: password,
      Url: url,
      Totp: totp,
      Notes: notes,
      Group: group,
      Fields: {},
      CustomFields: [],
      Tags: [],
      History: [],
      Favorite: false,
      Archived: false,
      DeletedAt: null,
      CreatedAt: now,
      UpdatedAt: now,
      PasswordChangedAt: password ? now : null
    });
  }
  return imported;
}

function updateStrengthMeter(prefix, value) {
  const box = $(prefix + "Strength");
  const bar = $(prefix + "StrengthBar");
  const text = $(prefix + "StrengthText");
  if (!box || !bar || !text) return;
  if (prefix === "editor" && !value) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  const score = estimatePasswordStrength(value);
  bar.style.width = score.percent + "%";
  bar.className = "strength-bar " + score.level;
  text.textContent = score.label;
}

function formatDate(iso) {
  if (!iso) return "—";
  try { return new Date(iso).toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" }); }
  catch { return iso; }
}

async function copySecret(value, label = "Parola") {
  const secret = value || "";
  if (!secret) { toast(`Kopyalanacak ${label.toLocaleLowerCase("tr-TR")} yok.`); return; }
  try {
    await navigator.clipboard.writeText(secret);
    const nonce = ++clipboardNonce;
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(async () => {
      if (nonce !== clipboardNonce) return;
      try {
        if (navigator.permissions?.query) {
          const perm = await navigator.permissions.query({ name: "clipboard-read" }).catch(() => null);
          if (perm?.state === "granted") {
            const current = await navigator.clipboard.readText();
            if (current !== secret) return;
          }
        }
        await navigator.clipboard.writeText("");
      } catch {}
    }, 30000);
    toast(`${label} kopyalandı; pano 30 saniye sonra temizlenir.`);
  } catch {
    toast("Pano erişimi için HTTPS gerekir.");
  }
}

async function copyText(value, label = "Değer") {
  if (!value) { toast(`Kopyalanacak ${label.toLocaleLowerCase("tr-TR")} yok.`); return; }
  try {
    await navigator.clipboard.writeText(value);
    toast(`${label} kopyalandı.`);
  } catch {
    toast("Pano erişimi için HTTPS gerekir.");
  }
}

function openLargeType(value) {
  largeTypeSecret = value || "";
  const target = $("largeTypeValue");
  target.replaceChildren();
  for (const ch of largeTypeSecret) {
    const span = document.createElement("span");
    span.textContent = ch === " " ? "␣" : ch;
    span.className = /\d/.test(ch) ? "lt-digit" : /[^A-Za-z0-9]/.test(ch) ? "lt-symbol" : "lt-letter";
    target.append(span);
  }
  $("largeTypeDialog").showModal();
}

function clearTotpTimer() {
  if (totpTimer) { clearInterval(totpTimer); totpTimer = null; }
}

function setActiveNav() {
  document.querySelectorAll(".nav-item[data-view]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === currentView);
  });
}

function renderCategories() {
  const list = $("categoryList");
  if (!list) return;
  list.replaceChildren();
  const counts = new Map();
  for (const e of vault.Entries || []) {
    if (e.DeletedAt || e.Archived) continue;
    const t = e.Type || "login";
    counts.set(t, (counts.get(t) || 0) + 1);
  }
  for (const [typeKey, meta] of Object.entries(ENTRY_TYPES)) {
    const count = counts.get(typeKey) || 0;
    if (!count && currentCategory !== typeKey) continue;
    const btn = document.createElement("button");
    btn.className = "group-item" + (currentView === "all" && currentCategory === typeKey ? " active" : "");
    btn.textContent = `${meta.icon}　${meta.label} (${count})`;
    btn.onclick = () => {
      currentView = "all";
      currentGroup = "";
      currentCategory = typeKey;
      setActiveNav();
      renderCategories();
      renderGroups();
      renderEntries();
      showDetails(null);
    };
    list.append(btn);
  }
}

function updateWatchtowerBadge() {
  const badge = $("watchtowerBadge");
  if (!badge) return;
  const report = analyzeWatchtower(vault.Entries || []);
  badge.textContent = String(report.totalIssues);
  badge.classList.toggle("hidden", report.totalIssues === 0);
}

function renderGroups() {
  const list = $("groupList");
  list.replaceChildren();
  const all = document.createElement("button");
  all.className = "group-item" + (currentView === "all" && !currentGroup && !currentCategory ? " active" : "");
  all.textContent = "•　Tüm kayıtlar";
  all.onclick = () => { currentView = "all"; currentGroup = ""; currentCategory = ""; setActiveNav(); renderCategories(); renderGroups(); renderEntries(); showDetails(null); };
  list.append(all);
  for (const name of vault.Groups || []) {
    const b = document.createElement("button");
    b.className = "group-item" + (currentView === "all" && currentGroup === name ? " active" : "");
    b.textContent = "•　" + name;
    b.onclick = () => { currentView = "all"; currentGroup = name; currentCategory = ""; setActiveNav(); renderCategories(); renderGroups(); renderEntries(); showDetails(null); };
    list.append(b);
  }
}

function renderWatchtower() {
  clearTotpTimer();
  currentId = null;
  const pane = $("details");
  pane.replaceChildren();
  const report = analyzeWatchtower(vault.Entries || []);
  const header = document.createElement("div");
  header.className = "wt-header";
  const left = document.createElement("div");
  const ey = document.createElement("p");
  ey.className = "eyebrow";
  ey.textContent = "GÜVENLİK SAĞLIĞI · %100 YEREL";
  const h1 = document.createElement("h1");
  h1.textContent = "Watchtower Özeti";
  const sub = document.createElement("p");
  sub.className = "muted";
  sub.textContent = `${report.totalEntries} aktif kayıt tarandı. Hiçbir veri tarayıcı dışına gönderilmedi.`;
  left.append(ey, h1, sub);
  const scoreEl = document.createElement("div");
  scoreEl.className = "wt-score" + (report.score < 60 ? " bad" : report.score < 85 ? " warn" : "");
  scoreEl.textContent = `${report.score}/100`;
  header.append(left, scoreEl);
  pane.append(header);

  const grid = document.createElement("div");
  grid.className = "wt-grid";
  const cards = [
    ["Zayıf parolalar", report.weak.length, report.weak.length ? "issue" : "ok"],
    ["Tekrarlanan gruplar", report.reusedGroups.length, report.reusedGroups.length ? "issue" : "ok"],
    ["Güvensiz http://", report.unsecured.length, report.unsecured.length ? "warn" : "ok"],
    ["2FA eksik girişler", report.missingTotp.length, report.missingTotp.length ? "warn" : "ok"],
    ["Süresi yaklaşan/dolan", report.expiring.length, report.expiring.length ? "warn" : "ok"],
    ["Kopya kayıt grupları", report.duplicates.length, report.duplicates.length ? "warn" : "ok"]
  ];
  for (const [label, count, kind] of cards) {
    const card = document.createElement("div");
    card.className = `wt-card ${kind}`;
    const st = document.createElement("strong");
    st.textContent = label;
    const cnt = document.createElement("div");
    cnt.className = "wt-count";
    cnt.textContent = String(count);
    card.append(st, cnt);
    grid.append(card);
  }
  pane.append(grid);

  const hibpBox = document.createElement("div");
  hibpBox.className = "detail-field";
  hibpBox.style.maxWidth = "820px";
  hibpBox.style.marginBottom = "18px";
  const hibpHead = document.createElement("div");
  hibpHead.className = "field-head";
  const hibpTitle = document.createElement("strong");
  hibpTitle.textContent = "Bilinen Sızıntı Kontrolü (İsteğe bağlı · HIBP k-anonymity)";
  const hibpBtn = document.createElement("button");
  hibpBtn.type = "button";
  hibpBtn.className = "secondary";
  hibpBtn.disabled = pwnedChecking;
  hibpBtn.textContent = pwnedChecking ? "Kontrol ediliyor…" : "Sızıntı kontrolü yap";
  hibpBtn.onclick = checkPwnedPasswords;
  hibpHead.append(hibpTitle, hibpBtn);
  const hibpNote = document.createElement("small");
  hibpNote.className = "muted";
  hibpNote.textContent = pwnedStatus || "Yalnızca SHA-1 özetinin ilk 5 karakteri sunucu vekili üzerinden gönderilir (Add-Padding: true). Tam parola ve tam hash cihazdan çıkmaz.";
  hibpBox.append(hibpHead, hibpNote);
  pane.append(hibpBox);

  const reminders = [];
  const lastExp = user ? getLastExportDate(user.username) : null;
  if (!lastExp || (Date.now() - lastExp.getTime()) > 30 * 24 * 60 * 60 * 1000) {
    reminders.push({
      label: lastExp ? `Son şifreli yedek ${Math.floor((Date.now() - lastExp.getTime()) / 86400000)} gün önce alındı` : "Henüz .kasa şifreli yedek alınmadı",
      btnText: "Şifreli yedek al",
      action: exportEncryptedVault
    });
  }
  if (lastPasskeyCount === 0) {
    reminders.push({
      label: "Donanım anahtarı / Passkey 2FA tanımlanmadı",
      btnText: "Passkey ekle",
      action: openDeviceManager
    });
  }
  const stale = staleTrashEntries();
  if (stale.length) {
    reminders.push({
      label: `Son silinenlerde 30 günden eski ${stale.length} kayıt var`,
      btnText: "Eskileri temizle",
      action: async () => {
        const flagged = stale.find(e => e.RequireReprompt);
        if (flagged && !(await ensureReprompt(flagged, "30 günden eski çöp kutusu kayıtlarını silme"))) return;
        if (!await askConfirm(`30 günden eski ${stale.length} kayıt kalıcı olarak silinecek. Devam edilsin mi?`, { title: "Eski çöp kayıtlarını temizle", okText: "Temizle", danger: true })) return;
        const drop = new Set(stale.map(e => e.Id));
        const ok = await mutateVault(() => {
          vault.Entries = vault.Entries.filter(e => !drop.has(e.Id));
          if (currentId && drop.has(currentId)) currentId = null;
        });
        if (!ok) return;
        toast(`${stale.length} eski kayıt temizlendi.`);
        renderWatchtower();
      }
    });
  }
  for (const r of reminders) {
    const box = document.createElement("div");
    box.className = "detail-field";
    box.style.maxWidth = "820px";
    box.style.marginBottom = "10px";
    const row = document.createElement("div");
    row.className = "field-head";
    const txt = document.createElement("small");
    txt.className = "muted";
    txt.textContent = r.label;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary";
    btn.textContent = r.btnText;
    btn.onclick = r.action;
    row.append(txt, btn);
    box.append(row);
    pane.append(box);
  }

  const jump = entry => {
    currentView = "all";
    currentGroup = "";
    currentCategory = "";
    setActiveNav();
    renderCategories();
    renderGroups();
    showDetails(entry);
  };
  const addSection = (titleText, items, detailFn) => {
    if (!items.length) return;
    const sec = document.createElement("div");
    sec.className = "wt-section";
    const h3 = document.createElement("h3");
    h3.textContent = titleText;
    sec.append(h3);
    for (const item of items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "wt-item";
      const info = document.createElement("strong");
      info.textContent = item.Title || item.entry?.Title || "Adsız";
      const small = document.createElement("small");
      small.textContent = detailFn(item);
      btn.append(info, small);
      btn.onclick = () => jump(item.entry || item);
      sec.append(btn);
    }
    pane.append(sec);
  };

  const breachedItems = (vault.Entries || [])
    .filter(e => !e.DeletedAt && !e.Archived && pwnedResults.has(e.Id))
    .map(entry => ({ entry, reason: `Bilinen sızıntılarda ${pwnedResults.get(entry.Id)} kez görüldü` }));
  addSection("Sızıntılarda Bulunan Parolalar (HIBP)", breachedItems, i => i.reason);
  addSection("Zayıf Parolalar", report.weak, i => i.reason);
  for (let idx = 0; idx < report.reusedGroups.length; idx++) {
    addSection(`Tekrarlanan Parola Grubu #${idx + 1}`, report.reusedGroups[idx], e => e.Username || e.Url || e.Group);
  }
  addSection("Güvensiz HTTP Adresleri", report.unsecured, i => i.entry.Url || i.reason);
  addSection("Süresi Dolan / Yaklaşan Kayıtlar", report.expiring, i => i.reason);
  addSection("2FA / TOTP Tanımlanmamış Girişler", report.missingTotp.slice(0, 15), i => i.entry.Url || i.reason);
  for (let idx = 0; idx < report.duplicates.length; idx++) {
    addSection(`Kopya Kayıt Grubu #${idx + 1}`, report.duplicates[idx], e => e.Username || e.Group);
  }
  if (!report.totalIssues && !report.missingTotp.length && !breachedItems.length) {
    const ok = document.createElement("div");
    ok.className = "detail-banner";
    ok.textContent = "Harika! Aktif kayıtlarında güvenlik sorunu tespit edilmedi.";
    pane.append(ok);
  }
}

function renderEntries() {
  updateWatchtowerBadge();
  renderCategories();
  const list = $("entries"), q = $("searchInput").value;
  list.replaceChildren();
  let rows = (vault.Entries || []).filter(e => {
    if (currentView === "trash") return !!e.DeletedAt;
    if (e.DeletedAt) return false;
    if (currentView === "archive") return !!e.Archived;
    if (e.Archived) return false;
    if (currentView === "favorites") return !!e.Favorite;
    if (currentView === "watchtower") return true;
    if (currentCategory && (e.Type || "login") !== currentCategory) return false;
    return !currentGroup || e.Group === currentGroup;
  });
  if (q.trim()) rows = rows.filter(e => matchesSearchQuery(e, q));
  rows = sortEntries(rows, currentSort);
  const titleMap = { favorites: "Favoriler", archive: "Arşiv", trash: "Son silinenler", watchtower: "Güvenlik" };
  const catLabel = currentCategory && ENTRY_TYPES[currentCategory] ? ENTRY_TYPES[currentCategory].label : "";
  $("listTitle").textContent = q.trim() ? "Arama sonuçları" : (titleMap[currentView] || catLabel || currentGroup || "Tüm öğeler");
  $("entryCount").textContent = rows.length;
  $("emptyList").classList.toggle("hidden", rows.length > 0);
  $("emptyTrash").classList.toggle("hidden", !(currentView === "trash" && (vault.Entries || []).some(e => e.DeletedAt)));
  for (const item of rows) {
    const typeKey = item.Type || "login";
    const row = document.createElement("button");
    row.className = "entry-row" + (currentId === item.Id ? " selected" : "");
    const icon = document.createElement("span");
    icon.className = `entry-icon type-${typeKey}`;
    icon.textContent = typeKey === "login" ? (item.Title || "?").slice(0, 2).toLocaleUpperCase("tr-TR") : (ENTRY_TYPES[typeKey]?.icon || "•");
    const data = document.createElement("span");
    data.className = "entry-copy";
    const title = document.createElement("strong");
    title.textContent = (item.Favorite && !item.DeletedAt ? "★ " : "") + item.Title;
    const sub = document.createElement("small");
    sub.textContent = item.Username || item.Fields?.cardholder || item.Fields?.iban || item.Fields?.ssid || item.Fields?.fullName || ENTRY_TYPES[typeKey]?.label || item.Group || "";
    data.append(title, sub);
    row.append(icon, data);
    row.onclick = () => showDetails(item);
    list.append(row);
  }
}

function createTotpCard(secret, entry = null) {
  const card = document.createElement("div");
  card.className = "detail-field totp-card";
  const head = document.createElement("div");
  head.className = "field-head";
  const label = document.createElement("span");
  label.className = "field-label";
  label.textContent = "Tek Kullanımlık Kod (2FA / TOTP)";
  const btnWrap = document.createElement("div");
  btnWrap.className = "field-actions";
  let unlocked = !entry?.RequireReprompt;
  let lastCode = "";
  const revealBtn = document.createElement("button");
  revealBtn.type = "button";
  revealBtn.className = "mini-btn";
  revealBtn.textContent = "Kodu göster";
  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "mini-btn";
  copyBtn.textContent = "Kopyala";
  if (entry?.RequireReprompt) btnWrap.append(revealBtn);
  btnWrap.append(copyBtn);
  head.append(label, btnWrap);

  const row = document.createElement("div");
  row.className = "totp-row";
  const codeEl = document.createElement("div");
  codeEl.className = "totp-code";
  codeEl.textContent = unlocked ? "··· ···" : "••• •••";
  const timerEl = document.createElement("span");
  timerEl.className = "totp-timer";
  row.append(codeEl, timerEl);

  const prog = document.createElement("div");
  prog.className = "totp-progress";
  const fill = document.createElement("div");
  fill.className = "totp-fill";
  prog.append(fill);

  card.append(head, row, prog);

  const startTicker = () => {
    const tick = async () => {
      try {
        const res = await generateTotpCode(secret);
        if (!res) return;
        lastCode = res.code;
        const half = Math.floor(res.code.length / 2);
        codeEl.textContent = `${res.code.slice(0, half)} ${res.code.slice(half)}`;
        timerEl.textContent = `${res.remaining} sn`;
        fill.style.width = `${Math.max(0, Math.min(100, (res.remaining / res.period) * 100))}%`;
      } catch {
        codeEl.textContent = "Geçersiz TOTP";
        timerEl.textContent = "";
        fill.style.width = "0%";
        clearTotpTimer();
      }
    };
    tick();
    clearTotpTimer();
    totpTimer = setInterval(tick, 1000);
  };
  revealBtn.onclick = async () => {
    if (!unlocked) {
      if (!(await ensureReprompt(entry, "TOTP kodu görüntüleme"))) return;
      unlocked = true;
      revealBtn.textContent = "Gizle";
      startTicker();
    } else {
      unlocked = false;
      lastCode = "";
      clearTotpTimer();
      codeEl.textContent = "••• •••";
      timerEl.textContent = "";
      fill.style.width = "0%";
      revealBtn.textContent = "Kodu göster";
    }
  };
  copyBtn.onclick = async () => {
    if (!unlocked) {
      if (!(await ensureReprompt(entry, "TOTP kodu kopyalama"))) return;
      unlocked = true;
      revealBtn.textContent = "Gizle";
      try {
        const res = await generateTotpCode(secret);
        if (res) lastCode = res.code;
      } catch {
        codeEl.textContent = "Geçersiz TOTP";
        toast("Geçersiz TOTP anahtarı.");
        return;
      }
      startTicker();
    }
    copySecret(lastCode, "2FA kodu");
  };
  if (unlocked) startTicker();
  return card;
}

function showDetails(entry) {
  clearTotpTimer();
  if (!entry && currentView === "watchtower") { renderWatchtower(); renderEntries(); return; }
  currentId = entry ? entry.Id : null;
  const pane = $("details");
  pane.replaceChildren();
  if (!entry) {
    const e = document.createElement("div");
    e.className = "empty-details";
    e.textContent = "Bir kayıt seç veya yeni kayıt oluştur.";
    pane.append(e);
    renderEntries();
    return;
  }
  const typeKey = entry.Type || "login";
  const typeMeta = ENTRY_TYPES[typeKey] || ENTRY_TYPES.login;
  const top = document.createElement("div");
  top.className = "detail-header";
  const badge = document.createElement("span");
  badge.className = `detail-icon type-${typeKey}`;
  badge.textContent = typeKey === "login" ? (entry.Title || "?").slice(0, 2).toLocaleUpperCase("tr-TR") : typeMeta.icon;
  const titleWrap = document.createElement("div");
  titleWrap.style.flex = "1";
  const title = document.createElement("h1");
  title.style.margin = "0 0 4px";
  title.textContent = entry.Title;
  const typeBadge = document.createElement("span");
  typeBadge.className = "type-badge";
  typeBadge.textContent = `${typeMeta.icon} ${typeMeta.label}`;
  titleWrap.append(title, typeBadge);
  if (entry.RequireReprompt) {
    const lockBadge = document.createElement("span");
    lockBadge.className = "type-badge";
    lockBadge.textContent = "🔒 Tekrar doğrulama";
    titleWrap.append(" ", lockBadge);
  }
  top.append(badge, titleWrap);
  if (!entry.DeletedAt) {
    const edit = document.createElement("button");
    edit.className = "secondary";
    edit.textContent = "Düzenle";
    edit.onclick = async () => { if (await ensureReprompt(entry, "düzenleme")) openEditor(entry); };
    top.append(edit);
  }
  pane.append(top);
  if (pwnedResults.has(entry.Id)) {
    const warnBanner = document.createElement("div");
    warnBanner.className = "detail-banner trash";
    warnBanner.textContent = `Bu parola bilinen veri sızıntılarında ${pwnedResults.get(entry.Id)} kez görüldü (HIBP). Değiştirmen önerilir.`;
    pane.append(warnBanner);
  }
  if (entry.DeletedAt) {
    const banner = document.createElement("div");
    banner.className = "detail-banner trash";
    banner.textContent = `Bu kayıt son silinenlerde (${formatDate(entry.DeletedAt)}). Geri yükleyebilir veya kalıcı olarak silebilirsin.`;
    pane.append(banner);
  } else if (entry.Archived) {
    const banner = document.createElement("div");
    banner.className = "detail-banner";
    banner.textContent = "Bu kayıt arşivlendi ve ana listelerde gizleniyor.";
    pane.append(banner);
  }
  if (Array.isArray(entry.Tags) && entry.Tags.length) {
    const tagRow = document.createElement("div");
    tagRow.className = "tag-row";
    for (const tag of entry.Tags) {
      const pill = document.createElement("span");
      pill.className = "tag-pill";
      pill.textContent = "#" + tag;
      tagRow.append(pill);
    }
    pane.append(tagRow);
  }
  if (typeKey === "login") {
    pane.append(
      field("Kullanıcı adı", entry.Username, { label: "Kullanıcı adı", entry }),
      field("Parola", entry.Password, { secret: true, label: "Parola", entry }),
      field("Web adresi", entry.Url, { url: true, label: "Web adresi", entry })
    );
    if (entry.Totp) pane.append(createTotpCard(entry.Totp, entry));
  } else if (typeMeta.fields.length) {
    for (const def of typeMeta.fields) {
      const val = entry.Fields?.[def.key] || "";
      if (val) pane.append(field(def.label, val, { secret: !!def.secret, multiline: !!def.multiline, label: def.label, entry }));
    }
  }
  if (Array.isArray(entry.CustomFields)) {
    for (const cf of entry.CustomFields) {
      if (!cf.label && !cf.value) continue;
      pane.append(field(cf.label || "Özel alan", cf.value, { secret: !!cf.secret, label: cf.label || "Özel alan", entry }));
    }
  }
  pane.append(
    field("Grup", entry.Group, { copyable: false }),
    field("Notlar", entry.Notes, { multiline: true, label: "Notlar", entry })
  );
  const actions = document.createElement("div");
  actions.className = "detail-actions";
  if (entry.DeletedAt) {
    const restore = document.createElement("button");
    restore.className = "primary detail-action";
    restore.textContent = "Geri yükle";
    restore.onclick = async () => { if (await mutateVault(() => { entry.DeletedAt = null; entry.UpdatedAt = new Date().toISOString(); })) { toast("Kayıt geri yüklendi."); showDetails(entry); } };
    const purge = document.createElement("button");
    purge.className = "danger detail-action";
    purge.textContent = "Kalıcı olarak sil";
    purge.onclick = async () => { if (!await ensureReprompt(entry, "kalıcı silme")) return; if (!await askConfirm("Bu kayıt kalıcı olarak silinecek. Devam edilsin mi?", { title: "Kalıcı olarak sil", okText: "Sil", danger: true })) return; if (await mutateVault(() => { vault.Entries = vault.Entries.filter(x => x.Id !== entry.Id); currentId = null; })) { toast("Kayıt kalıcı olarak silindi."); showDetails(null); } };
    actions.append(restore, purge);
  } else {
    const fav = document.createElement("button");
    fav.className = "secondary detail-action";
    fav.textContent = entry.Favorite ? "★ Favorilerden çıkar" : "☆ Favorilere ekle";
    fav.onclick = async () => { if (await mutateVault(() => { entry.Favorite = !entry.Favorite; entry.UpdatedAt = new Date().toISOString(); })) showDetails(entry); };
    const archive = document.createElement("button");
    archive.className = "secondary detail-action";
    archive.textContent = entry.Archived ? "Arşivden çıkar" : "Arşivle";
    archive.onclick = async () => { if (await mutateVault(() => { entry.Archived = !entry.Archived; entry.UpdatedAt = new Date().toISOString(); })) { toast(entry.Archived ? "Kayıt arşivlendi." : "Kayıt arşivden çıkarıldı."); showDetails(null); } };
    if (Array.isArray(entry.History) && entry.History.length) {
      const histBtn = document.createElement("button");
      histBtn.className = "secondary detail-action";
      histBtn.textContent = `Geçmiş (${entry.History.length})`;
      histBtn.onclick = () => openEntryHistory(entry);
      actions.append(histBtn);
    }
    const del = document.createElement("button");
    del.className = "danger detail-action";
    del.textContent = "Son silinenlere taşı";
    del.onclick = async () => { if (await mutateVault(() => { entry.DeletedAt = new Date().toISOString(); entry.Favorite = false; currentId = null; })) { toast("Kayıt son silinenlere taşındı."); showDetails(null); } };
    actions.append(fav, archive, del);
  }
  pane.append(actions);
  const meta = document.createElement("div");
  meta.className = "detail-meta";
  if (entry.CreatedAt) { const c = document.createElement("span"); c.textContent = "Oluşturuldu: " + formatDate(entry.CreatedAt); meta.append(c); }
  if (entry.UpdatedAt) { const u = document.createElement("span"); u.textContent = "Güncellendi: " + formatDate(entry.UpdatedAt); meta.append(u); }
  if (entry.PasswordChangedAt) { const p = document.createElement("span"); p.textContent = "Parola güncellendi: " + formatDate(entry.PasswordChangedAt); meta.append(p); }
  if (meta.childElementCount) pane.append(meta);
  renderEntries();
}

async function openEntryHistory(entry) {
  if (!await ensureReprompt(entry, "sürüm geçmişi")) return;
  const list = $("entryHistoryList");
  list.replaceChildren();
  const versions = Array.isArray(entry.History) ? entry.History : [];
  if (!versions.length) {
    list.textContent = "Bu kayıt için önceki sürüm bulunmuyor.";
    $("entryHistoryDialog").showModal();
    return;
  }
  versions.forEach((snap, idx) => {
    const row = document.createElement("div");
    row.className = "device-row";
    const title = document.createElement("strong");
    title.textContent = snap.Title || entry.Title;
    const sub = document.createElement("small");
    const typeLabel = Object.hasOwn(ENTRY_TYPES, snap.Type) ? ENTRY_TYPES[snap.Type].label : "";
    sub.textContent = `${formatDate(snap.SavedAt)} · ${snap.Username || typeLabel}`;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary";
    btn.textContent = "Geri yükle";
    btn.onclick = () => restoreEntryVersion(entry, idx);
    row.append(title, sub, btn);
    list.append(row);
  });
  $("entryHistoryDialog").showModal();
}

async function restoreEntryVersion(entry, index) {
  const target = entry.History?.[index];
  if (!target) return;
  if (!await ensureReprompt(entry, "eski sürüm geri yükleme")) return;
  if (!await askConfirm("Bu eski sürüm geri yüklenecek; mevcut durum geçmişe kaydedilecek. Devam edilsin mi?", { title: "Eski sürümü geri yükle", okText: "Geri yükle" })) return;
  const now = new Date().toISOString();
  const next = {
    ...entry,
    Type: target.Type || "login",
    Title: target.Title || entry.Title,
    Username: target.Username || "",
    Password: target.Password || "",
    Url: target.Url || "",
    Totp: target.Totp || "",
    Group: target.Group || entry.Group,
    Tags: Array.isArray(target.Tags) ? target.Tags.slice() : [],
    Fields: target.Fields && typeof target.Fields === "object" ? { ...target.Fields } : {},
    CustomFields: Array.isArray(target.CustomFields) ? target.CustomFields.map(f => ({ ...f })) : [],
    Notes: target.Notes || "",
    UpdatedAt: now,
    PasswordChangedAt: entry.Password !== target.Password ? now : entry.PasswordChangedAt
  };
  next.History = pushEntryHistory(entry, next);
  const ok = await mutateVault(() => {
    const pos = vault.Entries.findIndex(x => x.Id === entry.Id);
    if (pos >= 0) vault.Entries[pos] = next;
  });
  if (!ok) return;
  $("entryHistoryDialog").close();
  toast("Önceki sürüm geri yüklendi.");
  showDetails(next);
}

function field(label, value, options = {}) {
  const secret = !!options.secret;
  const copyable = options.copyable !== false && !!value;
  const card = document.createElement("div");
  card.className = "detail-field";
  const head = document.createElement("div");
  head.className = "field-head";
  const name = document.createElement("span");
  name.className = "field-label";
  name.textContent = label;
  const btns = document.createElement("div");
  btns.className = "field-actions";
  let revealed = false;
  const text = document.createElement("div");
  text.className = "field-value" + (secret ? " secret mono" : "") + (options.multiline ? " multiline" : "");
  const renderValue = () => {
    if (secret) text.textContent = value ? (revealed ? value : "••••••••••") : "—";
    else text.textContent = value || "—";
  };
  renderValue();
  if (secret && value) {
    const revealBtn = document.createElement("button");
    revealBtn.type = "button";
    revealBtn.className = "mini-btn";
    revealBtn.textContent = "Göster";
    revealBtn.onclick = async () => {
      if (!revealed && !(await ensureReprompt(options.entry, "görüntüleme"))) return;
      revealed = !revealed; revealBtn.textContent = revealed ? "Gizle" : "Göster"; renderValue();
    };
    const largeBtn = document.createElement("button");
    largeBtn.type = "button";
    largeBtn.className = "mini-btn";
    largeBtn.textContent = "Büyük";
    largeBtn.onclick = async () => { if (await ensureReprompt(options.entry, "büyük gösterim")) openLargeType(value); };
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "mini-btn";
    copyBtn.textContent = "Kopyala";
    copyBtn.onclick = async () => { if (await ensureReprompt(options.entry, "kopyalama")) copySecret(value, options.label || label); };
    btns.append(revealBtn, largeBtn, copyBtn);
  } else {
    if (options.url && value) {
      const safe = isSafeExternalUrl(value);
      if (safe) {
        const link = document.createElement("a");
        link.className = "mini-btn";
        link.href = safe;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Aç";
        btns.append(link);
      }
    }
    if (copyable) {
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "mini-btn";
      copyBtn.textContent = "Kopyala";
      copyBtn.onclick = () => copyText(value, options.label || label);
      btns.append(copyBtn);
    }
  }
  head.append(name, btns);
  card.append(head, text);
  return card;
}

function renderDynamicEditorFields(typeKey, values = {}) {
  const isLogin = typeKey === "login";
  $("loginFields").classList.toggle("hidden", !isLogin);
  const container = $("dynamicFields");
  container.replaceChildren();
  const defs = ENTRY_TYPES[typeKey]?.fields || [];
  container.classList.toggle("hidden", isLogin || !defs.length);
  for (const def of defs) {
    const label = document.createElement("label");
    label.htmlFor = "dyn_" + def.key;
    label.textContent = def.label;
    const input = document.createElement(def.multiline ? "textarea" : "input");
    input.id = "dyn_" + def.key;
    input.dataset.fieldKey = def.key;
    if (def.multiline) input.rows = 3;
    else input.type = def.secret ? "password" : "text";
    input.maxLength = def.multiline ? 8000 : 1024;
    input.autocomplete = "off";
    if (def.placeholder) input.placeholder = def.placeholder;
    input.value = values?.[def.key] || "";
    container.append(label, input);
  }
}

function addCustomFieldRow(item = { label: "", value: "", secret: false }) {
  const container = $("customFieldsEditor");
  const row = document.createElement("div");
  row.className = "custom-field-row";
  const labelInput = document.createElement("input");
  labelInput.type = "text";
  labelInput.placeholder = "Alan adı";
  labelInput.maxLength = 80;
  labelInput.value = item.label || "";
  const valInput = document.createElement("input");
  valInput.type = item.secret ? "password" : "text";
  valInput.placeholder = "Değer";
  valInput.maxLength = 2048;
  valInput.autocomplete = "off";
  valInput.value = item.value || "";
  const secretWrap = document.createElement("label");
  secretWrap.style.display = "flex";
  secretWrap.style.alignItems = "center";
  secretWrap.style.gap = "4px";
  secretWrap.style.fontSize = "11px";
  const secretChk = document.createElement("input");
  secretChk.type = "checkbox";
  secretChk.checked = !!item.secret;
  secretChk.onchange = () => { valInput.type = secretChk.checked ? "password" : "text"; };
  secretWrap.append(secretChk, document.createTextNode("Gizli"));
  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "mini-btn";
  delBtn.textContent = "×";
  delBtn.title = "Alanı kaldır";
  delBtn.onclick = () => row.remove();
  row.append(labelInput, valInput, secretWrap, delBtn);
  container.append(row);
}

function readCustomFieldRows() {
  const rows = [];
  for (const row of $("customFieldsEditor").querySelectorAll(".custom-field-row")) {
    const inputs = row.querySelectorAll("input");
    const label = inputs[0]?.value.trim() || "";
    const value = inputs[1]?.value || "";
    const secret = !!inputs[2]?.checked;
    if (label || value) rows.push({ label: label || "Özel alan", value, secret });
  }
  return rows.slice(0, 50);
}

function readDynamicFieldValues() {
  const out = {};
  for (const el of $("dynamicFields").querySelectorAll("[data-field-key]")) {
    const val = el.value.trim();
    if (val) out[el.dataset.fieldKey] = val;
  }
  return out;
}

function openEditor(entry) {
  const form = $("entryForm");
  form.reset();
  const typeKey = entry?.Type || (currentCategory || "login");
  $("entryId").value = entry ? entry.Id : "";
  $("entryType").value = ENTRY_TYPES[typeKey] ? typeKey : "login";
  $("editorTitle").textContent = entry ? "Kaydı düzenle" : "Yeni kayıt";
  $("title").value = entry?.Title || "";
  $("username").value = entry?.Username || "";
  $("password").value = entry?.Password || "";
  $("password").type = "password";
  $("toggleEditorPassword").textContent = "Göster";
  $("url").value = entry?.Url || "";
  $("totp").value = entry?.Totp || "";
  $("tags").value = Array.isArray(entry?.Tags) ? entry.Tags.join(", ") : "";
  $("notes").value = entry?.Notes || "";
  $("requireReprompt").checked = !!entry?.RequireReprompt;
  renderDynamicEditorFields($("entryType").value, entry?.Fields || {});
  $("customFieldsEditor").replaceChildren();
  for (const cf of entry?.CustomFields || []) addCustomFieldRow(cf);
  const select = $("groupSelect");
  select.replaceChildren();
  for (const g of vault.Groups || []) {
    const option = document.createElement("option");
    option.value = g;
    option.textContent = g;
    select.append(option);
  }
  select.value = entry?.Group || (vault.Groups || ["Kişisel"])[0];
  updateStrengthMeter("editor", $("password").value);
  $("editorDialog").showModal();
  $("title").focus();
}

async function saveEntry(event) {
  event.preventDefault();
  const id = $("entryId").value;
  const previous = id ? vault.Entries.find(x => x.Id === id) : null;
  const now = new Date().toISOString();
  const typeKey = ENTRY_TYPES[$("entryType").value] ? $("entryType").value : "login";
  if (previous && (previous.Type || "login") === "login" && typeKey !== "login" && (previous.Username || previous.Password || previous.Url || previous.Totp)) {
    const ok = await askConfirm("Bu kaydın kategorisini değiştirirsen mevcut kullanıcı adı, parola, URL ve 2FA alanları yeni sürümde temizlenecek (önceki sürüm kaydın Geçmiş bölümünde saklanır). Devam edilsin mi?", { title: "Kategori değişikliği uyarısı", okText: "Devam et", danger: true });
    if (!ok) return;
  }
  const nextPassword = typeKey === "login" ? $("password").value : "";
  const entry = {
    Id: id || crypto.randomUUID(),
    Type: typeKey,
    Title: $("title").value.trim(),
    Username: typeKey === "login" ? $("username").value : "",
    Password: nextPassword,
    Url: typeKey === "login" ? $("url").value.trim() : "",
    Totp: typeKey === "login" ? $("totp").value.trim() : "",
    Fields: typeKey === "login" ? {} : readDynamicFieldValues(),
    CustomFields: readCustomFieldRows(),
    Notes: $("notes").value,
    Group: $("groupSelect").value,
    Tags: parseTags($("tags").value),
    Favorite: previous ? !!previous.Favorite : false,
    Archived: previous ? !!previous.Archived : false,
    RequireReprompt: !!$("requireReprompt").checked,
    DeletedAt: previous ? previous.DeletedAt : null,
    CreatedAt: previous?.CreatedAt || now,
    UpdatedAt: now,
    PasswordChangedAt: !previous ? (nextPassword ? now : null) : (previous.Password !== nextPassword ? now : (previous.PasswordChangedAt || null))
  };
  if (!entry.Title) return;
  entry.History = pushEntryHistory(previous, entry);
  const previousEntries = vault.Entries.slice();
  const existing = vault.Entries.findIndex(x => x.Id === id);
  if (existing >= 0) vault.Entries[existing] = entry;
  else vault.Entries.unshift(entry);
  try {
    await persistVault();
  } catch (error) {
    vault.Entries = previousEntries;
    toast("Kayıt kaydedilemedi: " + error.message);
    return;
  }
  if (previous && previous.Password !== nextPassword) pwnedResults.delete(entry.Id);
  $("editorDialog").close();
  showDetails(entry);
}

async function openSessionsManager() {
  syncIdleLockUi();
  $("sessionsMessage").textContent = "";
  const sList = $("sessionList");
  const aList = $("auditList");
  sList.replaceChildren();
  aList.replaceChildren();
  try {
    const [sessRes, auditRes] = await Promise.all([api("/api/sessions"), api("/api/audit")]);
    for (const sess of sessRes.sessions || []) {
      const row = document.createElement("div");
      row.className = "device-row";
      const name = document.createElement("strong");
      name.textContent = sess.deviceName + (sess.isCurrent ? " · Aktif oturum" : "");
      const sub = document.createElement("small");
      sub.textContent = `Başlangıç: ${formatDate(sess.createdAt)} · Bitiş: ${formatDate(sess.expiresAt)}`;
      row.append(name, sub);
      if (!sess.isCurrent) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "danger";
        btn.textContent = "Kapat";
        btn.onclick = () => revokeActiveSession(sess.id);
        row.append(btn);
      }
      sList.append(row);
    }
    if (!sessRes.sessions?.length) sList.textContent = "Aktif oturum bulunamadı.";
    for (const ev of auditRes.events || []) {
      const row = document.createElement("div");
      row.className = "device-row";
      const title = document.createElement("strong");
      title.textContent = ev.title;
      const sub = document.createElement("small");
      sub.textContent = `${ev.detail} · ${formatDate(ev.timestamp)}`;
      row.append(title, sub);
      aList.append(row);
    }
    if (!auditRes.events?.length) aList.textContent = "Henüz etkinlik kaydı yok.";
    $("sessionsDialog").showModal();
  } catch (error) {
    toast(error.message);
  }
}

async function revokeActiveSession(sessionId) {
  if (!await askConfirm("Bu oturum sonlandırılsın mı?", { title: "Oturumu sonlandır", okText: "Sonlandır", danger: true })) return;
  try {
    await api("/api/sessions/revoke", { method: "POST", body: JSON.stringify({ sessionId }) });
    await openSessionsManager();
    $("sessionsMessage").textContent = "Oturum kapatıldı.";
  } catch (error) {
    $("sessionsMessage").textContent = error.message;
  }
}

async function importExternalVault(file) {
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) { toast("İçe aktarılacak dosya 5 MB sınırını aşıyor."); return; }
  try {
    const content = await file.text();
    const defaultGroup = (vault.Groups || ["Kişisel"])[0];
    const parsed = parseExternalImport(file.name, content, defaultGroup);
    if (!parsed.length) { toast("İçe aktarılacak kayıt bulunamadı."); return; }
    if (!await askConfirm(`${parsed.length} kayıt bulundu. Mevcut kayıtların korunarak kasanın içine eklensin mi?`, { title: "İçe aktarma onayı", okText: "Ekle" })) return;
    const existingKeys = new Set((vault.Entries || []).map(e => `${e.Type || "login"}|${(e.Title || "").toLowerCase()}|${(e.Username || "").toLowerCase()}|${(e.Url || "").toLowerCase()}`));
    let added = 0, skipped = 0;
    const saved = await mutateVault(() => {
      for (const item of parsed) {
        if (!vault.Groups.includes(item.Group)) vault.Groups.push(item.Group);
        const key = `${item.Type}|${(item.Title || "").toLowerCase()}|${(item.Username || "").toLowerCase()}|${(item.Url || "").toLowerCase()}`;
        if (existingKeys.has(key)) { skipped++; continue; }
        existingKeys.add(key);
        vault.Entries.push(item);
        added++;
      }
    });
    if (!saved) return;
    renderGroups();
    renderEntries();
    toast(`${added} kayıt eklendi${skipped ? `, ${skipped} tekrar atlandı` : ""}.`);
  } catch (error) {
    toast(error.message);
  }
}

async function emptyTrashNow() {
  const trashed = (vault.Entries || []).filter(e => e.DeletedAt);
  const count = trashed.length;
  if (!count) return;
  const flagged = trashed.find(e => e.RequireReprompt);
  if (flagged && !(await ensureReprompt(flagged, "çöp kutusunu kalıcı boşaltma"))) return;
  if (!await askConfirm(`Son silinenlerdeki ${count} kayıt kalıcı olarak silinecek. Devam edilsin mi?`, { title: "Çöp kutusunu boşalt", okText: "Boşalt", danger: true })) return;
  const saved = await mutateVault(() => {
    vault.Entries = vault.Entries.filter(e => !e.DeletedAt);
    if (currentId && !vault.Entries.some(e => e.Id === currentId)) currentId = null;
  });
  if (!saved) return;
  toast("Çöp kutusu boşaltıldı.");
  showDetails(null);
}

function secureIndex(max) { const limit = Math.floor(0x100000000 / max) * max; let value; do { value = crypto.getRandomValues(new Uint32Array(1))[0]; } while (value >= limit); return value % max; }

function setGeneratorMode(mode) {
  generatorMode = mode === "passphrase" ? "passphrase" : "random";
  const isPhrase = generatorMode === "passphrase";
  $("modeRandom").classList.toggle("active", !isPhrase);
  $("modeRandom").setAttribute("aria-selected", String(!isPhrase));
  $("modePassphrase").classList.toggle("active", isPhrase);
  $("modePassphrase").setAttribute("aria-selected", String(isPhrase));
  $("randomOptions").classList.toggle("hidden", isPhrase);
  $("passphraseOptions").classList.toggle("hidden", !isPhrase);
  generate();
}

function generateRandomPassword() {
  const size = Number($("lengthRange").value);
  const avoid = $("avoidAmbiguous").checked;
  const strip = s => avoid ? s.replace(/[0Ol1I]/g, "") : s;
  const pools = [];
  if ($("useLetters").checked) pools.push(strip("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"));
  if ($("useNumbers").checked) pools.push(strip("0123456789"));
  if ($("useSymbols").checked) pools.push("!@#$%^&*()-_=+[]{};:,.?");
  const validPools = pools.filter(Boolean);
  if (!validPools.length) { toast("En az bir karakter türü seç."); return ""; }
  const chars = validPools.join("");
  const out = validPools.map(pool => pool[secureIndex(pool.length)]);
  while (out.length < size) out.push(chars[secureIndex(chars.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = secureIndex(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join("");
}

function generatePassphrase() {
  const count = Number($("wordCountRange").value);
  const sep = $("wordSeparator").value;
  const cap = $("capitalizeWords").checked;
  const addNum = $("includeWordNumber").checked;
  const words = [];
  for (let i = 0; i < count; i++) {
    let w = PASSPHRASE_WORDS[secureIndex(PASSPHRASE_WORDS.length)];
    if (cap) w = w[0].toLocaleUpperCase("tr-TR") + w.slice(1);
    words.push(w);
  }
  if (addNum) {
    const idx = secureIndex(words.length);
    words[idx] += String(secureIndex(10));
  }
  return words.join(sep);
}

function generate() {
  const pw = generatorMode === "passphrase" ? generatePassphrase() : generateRandomPassword();
  if (!pw) return;
  $("generatedPassword").value = pw;
  updateStrengthMeter("generator", pw);
}

async function addGroup() { const name = await askPrompt("Yeni grup", "Grup adı", ""); if (!name?.trim()) return; if (vault.Groups.some(g => g.toLocaleLowerCase("tr-TR") === name.trim().toLocaleLowerCase("tr-TR"))) { toast("Bu grup zaten var."); return; } if (await mutateVault(() => { vault.Groups.push(name.trim()); })) renderGroups(); }
async function removeGroup() { if (!currentGroup) { toast("Önce silmek istediğin grubu seç."); return; } if (vault.Groups.length < 2) { toast("En az bir grup kalmalı."); return; } const replacement = vault.Groups.find(g => g !== currentGroup); if (!await askConfirm(`“${currentGroup}” grubu silinsin mi? İçindeki kayıtlar “${replacement}” grubuna taşınacak.`, { title: "Grubu sil", okText: "Sil", danger: true })) return; if (await mutateVault(() => { vault.Entries.forEach(e => { if (e.Group === currentGroup) e.Group = replacement; }); vault.Groups = vault.Groups.filter(g => g !== currentGroup); currentGroup = replacement; })) renderGroups(); }
function logout(inactive = false) { const mins = effectiveIdleMinutes(); const request = api("/api/logout", { method: "POST", body: "{}" }).catch(() => {}); sessionStorage.removeItem("kasa-session-password"); closeApp(); if (inactive) message(`Kasa ${mins} dakika işlem yapılmadığı için kilitlendi.`, false); return request; }
function hasOpenDialog() { return Array.from(document.querySelectorAll("dialog")).some(d => d.open); }
function wireShortcuts() {
  document.addEventListener("keydown", event => {
    if (!user) return;
    const key = event.key.toLowerCase();
    const mod = event.ctrlKey || event.metaKey;
    if (mod && key === "k") { event.preventDefault(); $("searchInput").focus(); $("searchInput").select(); return; }
    if (mod && event.altKey && key === "n" && !hasOpenDialog()) { event.preventDefault(); openEditor(null); return; }
    if (mod && event.shiftKey && key === "l") { event.preventDefault(); logout(); return; }
    if (key === "escape" && !hasOpenDialog() && document.activeElement === $("searchInput") && $("searchInput").value) {
      $("searchInput").value = "";
      $("clearSearch").classList.add("hidden");
      renderEntries();
    }
  });
}
function wire() {
  $("loginForm").addEventListener("submit", doLogin);
  $("pairNewDevice").onclick = () => { $("pairingCodeBox").classList.add("hidden"); $("pairingStatus").textContent = ""; $("devicePairDialog").showModal(); };
  $("startPairing").onclick = beginPairing;
  $("cancelDevicePair").onclick = $("closeDevicePair").onclick = () => { clearTimeout(pairingTimer); pairingRequest = null; $("pairingCode").textContent = ""; $("pairingCodeBox").classList.add("hidden"); $("devicePairDialog").close(); };
  $("copyPairingCode").onclick = () => copyText($("pairingCode").textContent, "Eşleştirme kodu");
  $("setupFirstDevice").onclick = () => { $("firstDeviceMessage").textContent = ""; $("firstDeviceDialog").showModal(); };
  $("firstDeviceForm").addEventListener("submit", registerFirstDevice);
  $("closeFirstDevice").onclick = $("cancelFirstDevice").onclick = () => { $("deviceSetupCode").value = ""; $("firstDeviceDialog").close(); };
  $("deviceManagement").onclick = openDeviceManager;
  $("sessionManagement").onclick = openSessionsManager;
  $("closeSessions").onclick = () => $("sessionsDialog").close();
  $("idleLockSelect").onchange = () => setIdleMinutes($("idleLockSelect").value);
  $("closeEntryHistory").onclick = () => $("entryHistoryDialog").close();
  $("closeDevices").onclick = () => { $("deviceAdminPassword").value = ""; $("devicesDialog").close(); };
  $("approveDevice").onclick = approvePairingCode;
  $("registerPasskey").onclick = registerPasskey;
  $("repromptForm").addEventListener("submit", async event => {
    event.preventDefault();
    const ok = await verifyMasterPasswordLocal($("repromptPassword").value);
    if (!ok) { $("repromptMessage").textContent = "Ana parola hatalı."; $("repromptPassword").value = ""; $("repromptPassword").focus(); return; }
    finishReprompt(true);
  });
  $("closeReprompt").onclick = $("cancelReprompt").onclick = () => finishReprompt(false);
  $("repromptDialog").addEventListener("cancel", event => { event.preventDefault(); finishReprompt(false); });
  $("acceptConfirm").onclick = () => finishConfirm(true);
  $("closeConfirm").onclick = $("cancelConfirm").onclick = () => finishConfirm(false);
  $("confirmDialog").addEventListener("cancel", event => { event.preventDefault(); finishConfirm(false); });
  $("promptForm").addEventListener("submit", event => { event.preventDefault(); finishPrompt($("promptInput").value); });
  $("closePrompt").onclick = $("cancelPrompt").onclick = () => finishPrompt(null);
  $("promptDialog").addEventListener("cancel", event => { event.preventDefault(); finishPrompt(null); });
  for (const eventName of ["pointerdown", "keydown", "input", "touchstart"]) document.addEventListener(eventName, resetIdleLock, { passive: true });
  document.addEventListener("visibilitychange", () => { if (!document.hidden && user && !checkIdleLock()) pingSession(); });
  $("chooseLater").onclick = () => $("conflictDialog").close();
  $("chooseLocal").onclick = () => resolveConflict(true);
  $("chooseRemote").onclick = () => resolveConflict(false);
  $("newEntry").onclick = () => openEditor(null);
  $("entryForm").addEventListener("submit", saveEntry);
  $("entryType").onchange = () => renderDynamicEditorFields($("entryType").value, readDynamicFieldValues());
  $("addCustomField").onclick = () => addCustomFieldRow();
  $("cancelEdit").onclick = $("closeEditor").onclick = () => $("editorDialog").close();
  $("toggleEditorPassword").onclick = () => { const input = $("password"); const show = input.type === "password"; input.type = show ? "text" : "password"; $("toggleEditorPassword").textContent = show ? "Gizle" : "Göster"; };
  $("password").addEventListener("input", () => updateStrengthMeter("editor", $("password").value));
  $("searchInput").addEventListener("input", () => { $("clearSearch").classList.toggle("hidden", !$("searchInput").value); renderEntries(); });
  $("clearSearch").onclick = () => { $("searchInput").value = ""; $("clearSearch").classList.add("hidden"); renderEntries(); };
  $("sortSelect").onchange = () => { currentSort = $("sortSelect").value; renderEntries(); };
  $("emptyTrash").onclick = emptyTrashNow;
  $("addGroup").onclick = addGroup;
  $("deleteGroup").onclick = removeGroup;
  $("lockButton").onclick = () => logout();
  document.querySelectorAll(".nav-item[data-view]").forEach(b => b.onclick = () => { currentView = b.dataset.view; currentGroup = ""; currentCategory = ""; setActiveNav(); renderCategories(); renderGroups(); renderEntries(); showDetails(null); });
  $("generatePassword").onclick = () => { $("generatorDialog").showModal(); generate(); };
  $("closeGenerator").onclick = () => $("generatorDialog").close();
  $("modeRandom").onclick = () => setGeneratorMode("random");
  $("modePassphrase").onclick = () => setGeneratorMode("passphrase");
  $("lengthRange").oninput = () => { $("lengthOutput").value = $("lengthRange").value; generate(); };
  ["useLetters", "useNumbers", "useSymbols", "avoidAmbiguous"].forEach(id => $(id).onchange = generate);
  $("wordCountRange").oninput = () => { $("wordCountOutput").value = $("wordCountRange").value; generate(); };
  ["wordSeparator", "capitalizeWords", "includeWordNumber"].forEach(id => $(id).onchange = generate);
  $("makePassword").onclick = generate;
  $("copyGenerated").onclick = () => copySecret($("generatedPassword").value, "Üretilen parola");
  $("useGenerated").onclick = () => { $("password").value = $("generatedPassword").value; updateStrengthMeter("editor", $("password").value); $("generatorDialog").close(); };
  $("closeLargeType").onclick = $("doneLargeType").onclick = () => { largeTypeSecret = ""; $("largeTypeValue").replaceChildren(); $("largeTypeDialog").close(); };
  $("copyLargeType").onclick = () => copySecret(largeTypeSecret, "Parola");
  $("menuToggle").onclick = () => $("sidebar").classList.toggle("open");
  window.addEventListener("online", () => { if (user) syncNow(); });
  window.addEventListener("beforeunload", () => { if (clipboardTimer) clearTimeout(clipboardTimer); clearTotpTimer(); });
  wireShortcuts();
}
function wirePasswordChange() { $("passwordManagement").onclick = openPasswordChange; $("passwordChangeForm").addEventListener("submit", changeMasterPassword); $("upgradeAuthV2").onclick = upgradeToAuthV2; $("closePasswordChange").onclick = $("cancelPasswordChange").onclick = () => { $("passwordChangeForm").reset(); $("passwordChangeMessage").textContent = ""; $("passwordChangeDialog").close(); }; }
function wireResilience() {
  $("recoverAccount").onclick = () => { $("recoveryMessage").textContent = ""; $("recoveryDialog").showModal(); };
  $("recoveryForm").addEventListener("submit", recoverAccount);
  $("closeRecovery").onclick = $("cancelRecovery").onclick = () => { $("recoveryForm").reset(); $("recoveryMessage").textContent = ""; $("recoveryDialog").close(); };
  $("exportVault").onclick = exportEncryptedVault;
  $("importVault").onclick = () => $("importVaultFile").click();
  $("importVaultFile").onchange = () => importEncryptedVault($("importVaultFile").files?.[0]).finally(() => { $("importVaultFile").value = ""; });
  $("importExternal").onclick = () => $("importExternalFile").click();
  $("importExternalFile").onchange = () => importExternalVault($("importExternalFile").files?.[0]).finally(() => { $("importExternalFile").value = ""; });
  $("historyVault").onclick = openVaultHistory;
  $("closeHistory").onclick = () => $("historyDialog").close();
  $("secretKeyManagement").onclick = openSecretKeyManager;
  $("closeSecretKey").onclick = () => { pendingSecretKey = ""; emergencyKitDownloaded = false; $("secretKeyValue").textContent = ""; $("secretKeyMessage").textContent = ""; $("secretKeyDialog").close(); };
  $("copySecretKey").onclick = () => copySecret($("secretKeyValue").textContent, "Secret Key");
  $("downloadEmergencyKit").onclick = () => downloadEmergencyKitFile(pendingSecretKey);
  $("confirmEmergencyKit").onchange = syncEnableSecretKeyButton;
  $("enableSecretKey").onclick = enableSecretKeyProtection;
  $("redownloadEmergencyKit").onclick = () => downloadEmergencyKitFile(activeSecretKey);
  $("disableSecretKey").onclick = disableSecretKeyProtection;
  $("secretKeyPromptForm").addEventListener("submit", event => {
    event.preventDefault();
    finishSecretKeyPrompt({ secretKey: $("promptSecretKeyInput").value.trim(), remember: $("rememberSecretKey").checked });
  });
  $("closeSecretKeyPrompt").onclick = $("cancelSecretKeyPrompt").onclick = () => finishSecretKeyPrompt(null);
  $("secretKeyPromptDialog").addEventListener("cancel", event => { event.preventDefault(); finishSecretKeyPrompt(null); });
  $("dismissRecoveryAlert").onclick = dismissRecoveryAlert;
}
async function init() { idleMinutes = loadIdleMinutes(); syncIdleLockUi(); try { await openDb(); } catch { message("Bu tarayıcı yerel şifreli depolamayı açamadı."); } wire(); wirePasswordChange(); wireResilience(); if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("/sw.js").catch(() => {}); }
init();
