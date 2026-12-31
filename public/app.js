"use strict";
const $ = id => document.getElementById(id);
const ITERATIONS = 600000;
const IDLE_LOCK_MS = 10 * 60 * 1000;
const SESSION_KEEP_ALIVE_MS = 30 * 1000;
const DB_NAME = "kasa-web-local-v2";
let db, user, vault = { Entries: [], Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] };
let keyParts = null, snapshot = null, currentId = null, currentView = "all", currentGroup = "", currentSort = "favorites", generatorMode = "random", clipboardTimer, clipboardNonce = 0, largeTypeSecret = "", toastTimer, idleTimer, keepAliveTimer, pairingTimer, pairingRequest = null, syncing = false, masterPassword = "";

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
async function deriveVaultKey(password, salt, iterations) { const raw = await derive(password, un64(salt, "Kasa tuzu"), iterations, 512); const aes = await crypto.subtle.importKey("raw", raw.slice(0, 32), { name: "AES-CBC" }, false, ["encrypt", "decrypt"]); const mac = await crypto.subtle.importKey("raw", raw.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]); keyParts = { aes, mac }; raw.fill(0); }
function headerIterations(box) { if (box.Version === 1) return 310000; if (box.Version === 2 && box.KdfIterations === ITERATIONS) return ITERATIONS; throw new Error("Kasa biçimi desteklenmiyor."); }
function macData(version, iv, cipher) { const prefix = Uint8Array.of(version, 0, 0, 0); const out = new Uint8Array(prefix.length + iv.length + cipher.length); out.set(prefix); out.set(iv, prefix.length); out.set(cipher, prefix.length + iv.length); return out; }
async function decryptEnvelope(payload, password, salt) { const box = JSON.parse(new TextDecoder().decode(un64(payload, "Şifreli kasa zarfı"))); const iterations = headerIterations(box); await deriveVaultKey(password, salt, iterations); const iv = un64(box.IV, "Kasa IV değeri"), cipher = un64(box.Ciphertext, "Kasa şifreli içeriği"), mac = un64(box.MAC, "Kasa MAC değeri"); const valid = await crypto.subtle.verify("HMAC", keyParts.mac, mac, macData(box.Version, iv, cipher)); if (!valid) throw new Error("Ana parola yanlış veya kasa verisi değiştirilmiş."); const clear = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, keyParts.aes, cipher); const data = normalizeVault(JSON.parse(new TextDecoder().decode(clear))); if (iterations < ITERATIONS) await deriveVaultKey(password, salt, ITERATIONS); return data; }
function normalizeVault(data) { if (Array.isArray(data)) data = { Entries: data, Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] }; if (!data || typeof data !== "object") throw new Error("Kasa içeriği okunamadı."); data.Entries = Array.isArray(data.Entries) ? data.Entries : []; data.Groups = Array.isArray(data.Groups) && data.Groups.length ? data.Groups : ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"]; for (const entry of data.Entries) { entry.Id ||= crypto.randomUUID(); entry.Group ||= data.Groups[0]; entry.Favorite = !!entry.Favorite; entry.Archived = !!entry.Archived; entry.DeletedAt = typeof entry.DeletedAt === "string" && entry.DeletedAt ? entry.DeletedAt : null; entry.Tags = Array.isArray(entry.Tags) ? entry.Tags.filter(t => typeof t === "string" && t.trim()).map(t => t.trim()) : []; entry.CreatedAt = typeof entry.CreatedAt === "string" ? entry.CreatedAt : null; entry.UpdatedAt = typeof entry.UpdatedAt === "string" ? entry.UpdatedAt : null; entry.PasswordChangedAt = typeof entry.PasswordChangedAt === "string" ? entry.PasswordChangedAt : null; } return data; }
function isLegacyPayload(payload) { try { return JSON.parse(new TextDecoder().decode(un64(payload, "Şifreli kasa zarfı"))).Version === 1; } catch { return false; } }
async function encryptVault(password, salt) { const clear = bytesOf(JSON.stringify(vault)); const iv = randomBytes(16); const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, keyParts.aes, clear)); const mac = new Uint8Array(await crypto.subtle.sign("HMAC", keyParts.mac, macData(2, iv, cipher))); const box = { Version: 2, KdfIterations: ITERATIONS, IV: b64(iv), Ciphertext: b64(cipher), MAC: b64(mac) }; const encoded = b64(bytesOf(JSON.stringify(box))); clear.fill(0); return encoded; }
function profileKey(id) { return "profile:" + id; } function vaultKey(id) { return "vault:" + id; }
function status(text, kind = "") { $("syncStatus").textContent = text; $("syncInfo").textContent = "● " + text; $("syncInfo").className = "sync-info " + kind; }
function message(text, isError = true) { const el = $("loginMessage"); el.textContent = text; el.className = "message" + (isError ? " error" : ""); }
function toast(text) { const el = $("toast"); el.textContent = text; el.classList.add("show"); clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove("show"), 2400); }
async function api(url, options = {}) { const response = await fetch(url, { credentials: "same-origin", cache: "no-store", ...options, headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) } }); let body = {}; try { body = await response.json(); } catch {} if (!response.ok) { const e = new Error(body.error || `İstek başarısız (${response.status}).`); e.status = response.status; e.body = body; throw e; } return body; }
function resetIdleLock() { clearTimeout(idleTimer); if (user) idleTimer = setTimeout(() => logout(true), IDLE_LOCK_MS); }
async function pingSession() {
  if (!user) return;
  try { await api("/api/session/ping", { method: "POST", body: "{}" }); }
  catch (error) { if (error.status === 401) logout(true); }
}
function startSessionKeepAlive() {
  clearInterval(keepAliveTimer);
  if (!user) return;
  keepAliveTimer = setInterval(pingSession, SESSION_KEEP_ALIVE_MS);
}
function showApp() { $("loginView").classList.add("hidden"); $("appView").classList.remove("hidden"); $("accountName").textContent = user.username; renderGroups(); renderEntries(); resetIdleLock(); startSessionKeepAlive(); setTimeout(showConflictPrompt, 0); }
async function showConflictPrompt() { if (!user) return; const remote = await getLocal("conflict:" + user.id); if (remote && !$("conflictDialog").open) $("conflictDialog").showModal(); }
async function resolveConflict(useLocal) { const key = "conflict:" + user.id, remote = await getLocal(key); if (!remote || !snapshot) { $("conflictDialog").close(); return; } const local = snapshot; if (useLocal) { await putLocal("conflict-remote:" + user.id + ":" + remote.revision, remote); snapshot = { ...local, revision: remote.revision, pending: true, forcePush: true }; await putLocal(vaultKey(user.id), snapshot); await deleteLocal(key); $("conflictDialog").close(); status("Bu cihazdaki kopya seçildi · eşitleme bekliyor", "pending"); if (navigator.onLine) await syncNow(); } else { await putLocal("conflict-local:" + user.id + ":" + Date.now(), local); vault = await decryptEnvelope(remote.payload, masterPassword, remote.salt); snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false }; await putLocal(vaultKey(user.id), snapshot); await deleteLocal(key); $("conflictDialog").close(); renderGroups(); renderEntries(); showDetails(null); status("Turso kopyası seçildi · revizyon " + remote.revision); } }
async function beginPairing() { const username = $("loginUser").value; if (!username) return; try { const device = await getOrCreateDeviceKey(username); const pairing = await api("/api/device/pair", { method: "POST", body: JSON.stringify({ username, deviceId: device.deviceId, publicKey: device.publicKey, deviceName: $("pairDeviceName").value.trim() || "Yeni tarayıcı" }) }); pairingRequest = { username, requestId: pairing.requestId, expiresAt: pairing.expiresAt }; $("pairingCode").textContent = pairing.code; $("pairingCodeBox").classList.remove("hidden"); $("pairingStatus").textContent = "Kodu onaylı cihazdaki Cihazlar ekranına gir. 10 dakika içinde onay bekleniyor…"; clearTimeout(pairingTimer); pollPairingStatus(); } catch (error) { $("pairingStatus").textContent = error.message; } }
async function pollPairingStatus() { if (!pairingRequest) return; try { const state = await api("/api/device/pairing-status", { method: "POST", body: JSON.stringify({ username: pairingRequest.username, requestId: pairingRequest.requestId }) }); if (state.approved) { $("pairingStatus").textContent = "Cihaz onaylandı. Şimdi giriş ekranında ana parolanla oturum aç."; pairingRequest = null; return; } if (state.expired || Date.now() > pairingRequest.expiresAt) { $("pairingStatus").textContent = "Kodun süresi doldu. Yeni kod oluştur."; pairingRequest = null; return; } } catch (error) { $("pairingStatus").textContent = "Onay durumu alınamadı; bağlantı yeniden denenecek."; } pairingTimer = setTimeout(pollPairingStatus, 3000); }
async function registerFirstDevice(event) { event.preventDefault(); const username = $("loginUser").value, password = $("loginPassword").value, setupCode = $("deviceSetupCode").value; if (!password) { $("firstDeviceMessage").textContent = "Önce ana parolanı giriş ekranına yaz."; return; } const submit = $("firstDeviceForm").querySelector("button[type=submit]"); submit.disabled = true; $("firstDeviceMessage").textContent = "İlk cihaz kaydediliyor…"; try { const device = await getOrCreateDeviceKey(username), proof = await signedDeviceChallenge(username, device, "bootstrap"); await api("/api/device/bootstrap", { method: "POST", body: JSON.stringify({ username, password, setupCode, deviceId: device.deviceId, publicKey: device.publicKey, deviceName: $("firstDeviceName").value.trim() || "İlk tarayıcı", challengeId: proof.challengeId, signature: proof.signature }) }); $("deviceSetupCode").value = ""; $("firstDeviceDialog").close(); await onlineLogin(username, password); $("loginPassword").value = ""; } catch (error) { $("firstDeviceMessage").textContent = error.message; } finally { submit.disabled = false; } }
async function renderDeviceList() { const result = await api("/api/devices"), list = $("deviceList"); list.replaceChildren(); for (const device of result.devices) { const row = document.createElement("div"); row.className = "device-row"; const name = document.createElement("strong"); name.textContent = device.name + (device.id === result.currentDeviceId ? " · Bu cihaz" : ""); const date = document.createElement("small"); date.textContent = "Eklendi: " + device.createdAt; row.append(name, date); if (device.id !== result.currentDeviceId) { const revoke = document.createElement("button"); revoke.type = "button"; revoke.className = "danger"; revoke.textContent = "İzni kaldır"; revoke.onclick = () => revokeApprovedDevice(device.id, device.name); row.append(revoke); } list.append(row); } if (!result.devices.length) list.textContent = "Onaylı cihaz bulunamadı."; }
async function openDeviceManager() { try { $("devicePairCode").value = ""; $("deviceAdminPassword").value = ""; $("deviceAdminMessage").textContent = ""; await renderDeviceList(); $("devicesDialog").showModal(); } catch (error) { toast(error.message); } }
function openPasswordChange() { $("passwordChangeForm").reset(); $("passwordChangeMessage").textContent = ""; $("passwordChangeDialog").showModal(); $("currentMasterPassword").focus(); }
async function exportEncryptedVault() {
  if (!snapshot) { toast("İndirilecek kasa sürümü yok."); return; }
  const exportData = { format: "kasa-encrypted-export-v1", exportedAt: new Date().toISOString(), account: user.username, revision: snapshot.revision, salt: snapshot.salt, payload: snapshot.payload };
  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob), link = document.createElement("a");
  link.href = url; link.download = `kasa-${user.username}-${new Date().toISOString().slice(0, 10)}.kasa`;
  document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  toast("Şifreli kasa yedeği indirildi.");
}
async function importEncryptedVault(file) {
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (data.format !== "kasa-encrypted-export-v1" || typeof data.salt !== "string" || typeof data.payload !== "string") throw new Error("Bu dosya desteklenen şifreli kasa yedeği değil.");
    await decryptEnvelope(data.payload, masterPassword, data.salt);
    if (!confirm("Bu şifreli yedeği bu cihazın aktif yerel kopyası yap? Turso ile çakışma varsa seçim ekranı açılır.")) return;
    await putLocal("conflict-import:" + user.id + ":" + Date.now(), snapshot);
    await putLocal(vaultKey(user.id), { salt: data.salt, payload: data.payload, revision: Number.isSafeInteger(data.revision) ? data.revision : 0, pending: true });
    snapshot = { salt: data.salt, payload: data.payload, revision: Number.isSafeInteger(data.revision) ? data.revision : 0, pending: true };
    vault = await decryptEnvelope(data.payload, masterPassword, data.salt);
    renderGroups(); renderEntries(); showDetails(null); status("Şifreli yedek içe aktarıldı · eşitleme bekliyor", "pending");
    if (navigator.onLine) await syncNow();
  } catch (error) { toast(error.message); }
}
async function openVaultHistory() {
  try {
    const result = await api("/api/vault/history"), list = $("historyList");
    list.replaceChildren();
    if (!result.history.length) { list.textContent = "Henüz sürüm geçmişi yok."; $("historyDialog").showModal(); return; }
    for (const item of result.history) {
      const row = document.createElement("div"); row.className = "device-row";
      const title = document.createElement("strong"); title.textContent = "Sürüm " + item.revision;
      const date = document.createElement("small"); date.textContent = item.createdAt;
      const restore = document.createElement("button"); restore.type = "button"; restore.className = "secondary"; restore.textContent = "Görüntüle ve geri al";
      restore.onclick = () => restoreVaultHistory(item.revision);
      row.append(title, date, restore); list.append(row);
    }
    $("historyDialog").showModal();
  } catch (error) { toast(error.message); }
}
async function restoreVaultHistory(revision) {
  if (!confirm("Bu sürüm, mevcut kasa sürümünden daha eski olabilir. Mevcut kasa önce sürüm geçmişine saklanır. Bu sürümü geri almak istiyor musun?")) return;
  try {
    const result = await api("/api/vault/history/snapshot", { method: "POST", body: JSON.stringify({ revision }) });
    await decryptEnvelope(result.vault.payload, masterPassword, result.vault.salt);
    const restore = await api("/api/vault/history/restore", { method: "POST", body: JSON.stringify({ revision, expectedRevision: snapshot.revision }) });
    snapshot = { salt: restore.vault.salt, payload: restore.vault.payload, revision: restore.vault.revision, pending: false };
    await putLocal(vaultKey(user.id), snapshot);
    vault = await decryptEnvelope(snapshot.payload, masterPassword, snapshot.salt);
    renderGroups(); renderEntries(); showDetails(null); $("historyDialog").close();
    status("Sürüm " + revision + " geri alındı · revizyon " + snapshot.revision);
  } catch (error) { toast(error.message); }
}
async function recoverAccount(event) {
  event.preventDefault();
  const username = $("recoveryUser").value, password = $("recoveryPassword").value, setupCode = $("recoverySetupCode").value;
  try {
    await api("/api/account/recover", { method: "POST", body: JSON.stringify({ username, password, setupCode }) });
    $("recoveryDialog").close(); $("recoveryPassword").value = ""; $("recoverySetupCode").value = "";
    toast("Cihaz yetkileri sıfırlandı. Şimdi ilk cihazı yeniden kaydet.");
  } catch (error) { $("recoveryMessage").textContent = error.message; }
}
async function approvePairingCode() { const code = $("devicePairCode").value.trim(), password = $("deviceAdminPassword").value; if (!password) { $("deviceAdminMessage").textContent = "Onaylamak için ana parolanı gir."; return; } try { const result = await api("/api/device/approve", { method: "POST", body: JSON.stringify({ code, password }) }); $("deviceAdminMessage").textContent = result.deviceName + " onaylandı."; $("devicePairCode").value = ""; $("deviceAdminPassword").value = ""; await renderDeviceList(); } catch (error) { $("deviceAdminMessage").textContent = error.message; } }
async function revokeApprovedDevice(deviceId, deviceName) { if (!confirm(`${deviceName} cihazının erişimi kaldırılsın mı?`)) return; const password = $("deviceAdminPassword").value; if (!password) { $("deviceAdminMessage").textContent = "İzin kaldırmak için ana parolanı gir."; return; } try { await api("/api/device/revoke", { method: "POST", body: JSON.stringify({ deviceId, password }) }); $("deviceAdminPassword").value = ""; $("deviceAdminMessage").textContent = "Cihaz izni kaldırıldı."; await renderDeviceList(); } catch (error) { $("deviceAdminMessage").textContent = error.message; } }
function closeApp() { clearTimeout(idleTimer); clearInterval(keepAliveTimer); keepAliveTimer = null; clearTimeout(pairingTimer); pairingRequest = null; clearTimeout(clipboardTimer); clipboardNonce += 1; largeTypeSecret = ""; $("largeTypeValue").replaceChildren(); $("pairingCode").textContent = ""; $("pairingCodeBox").classList.add("hidden"); $("deviceAdminPassword").value = ""; $("deviceSetupCode").value = ""; if (window.kasaSyncTimer) clearInterval(window.kasaSyncTimer); for (const id of ["editorDialog", "generatorDialog", "largeTypeDialog", "conflictDialog", "devicesDialog", "passwordChangeDialog", "recoveryDialog", "historyDialog"]) if ($(id).open) $(id).close(); $("passwordChangeForm").reset(); $("recoveryForm").reset(); $("entryForm").reset(); $("password").type = "password"; $("toggleEditorPassword").textContent = "Göster"; $("editorStrength").classList.add("hidden"); $("generatedPassword").value = ""; $("searchInput").value = ""; $("clearSearch").classList.add("hidden"); $("emptyTrash").classList.add("hidden"); $("sortSelect").value = "favorites"; $("accountName").textContent = ""; $("syncStatus").textContent = "Kilitli"; $("entries").replaceChildren(); $("groupList").replaceChildren(); const details = $("details"), empty = document.createElement("div"); empty.className = "empty-details"; empty.textContent = "Bir kayıt seç veya yeni kayıt oluştur."; details.replaceChildren(empty); user = null; keyParts = null; snapshot = null; currentId = null; currentView = "all"; currentGroup = ""; currentSort = "favorites"; masterPassword = ""; vault = { Entries: [], Groups: ["Kişisel"] }; $("appView").classList.add("hidden"); $("loginView").classList.remove("hidden"); $("loginPassword").value = ""; $("loginPassword").focus(); }
async function localOfflineLogin(username, password) { const cachedUser = await getLocal("user:" + username); if (!cachedUser) throw new Error("Bu cihazda çevrimdışı kasa bulunmuyor. İlk bağlantı için internet gerekir."); const verifier = await derive(password, un64(cachedUser.authSalt, "Yerel parola doğrulama tuzu"), ITERATIONS, 256); if (b64(verifier) !== cachedUser.authVerifier) throw new Error("Kullanıcı adı veya parola hatalı."); user = { username, id: cachedUser.userId }; masterPassword = password; const saved = await getLocal(vaultKey(user.id)); if (!saved) throw new Error("Bu cihazda açılabilecek kasa bulunmuyor."); snapshot = saved; vault = await decryptEnvelope(saved.payload, password, saved.salt); if (isLegacyPayload(saved.payload)) { snapshot = { ...saved, payload: await encryptVault(password, saved.salt), pending: true }; await putLocal(vaultKey(user.id), snapshot); } showApp(); status(saved.pending ? "Çevrimdışı · eşitleme bekliyor" : "Çevrimdışı · yerel kasa", "pending"); startSyncLoop(); }
async function cacheOfflineVerifier(password) { const profileSalt = randomBytes(16); const authVerifier = await derive(password, profileSalt, ITERATIONS, 256); await putLocal("user:" + user.username, { userId: user.id, authSalt: b64(profileSalt), authVerifier: b64(authVerifier) }); }
async function onlineLogin(username, password) { const device = await getLocal(deviceKeyName(username)); if (!device?.privateKey) { const e = new Error("Bu tarayıcı henüz cihaz olarak onaylanmadı."); e.code = "DEVICE_UNAPPROVED"; throw e; } const proof = await signedDeviceChallenge(username, device, "login"); const result = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password, deviceId: device.deviceId, challengeId: proof.challengeId, signature: proof.signature }) }); user = { username: result.username, id: result.userId }; masterPassword = password; await cacheOfflineVerifier(password); const local = await getLocal(vaultKey(user.id)); let remote;
  try { remote = (await api("/api/vault")).vault; } catch (err) { if (local) { snapshot = local; vault = await decryptEnvelope(local.payload, password, local.salt); showApp(); status("Turso erişilemiyor · yerel veri korundu", "pending"); startSyncLoop(); return; } throw err; }
  if (remote && local && local.pending) {
    snapshot = local; vault = await decryptEnvelope(local.payload, password, local.salt); if (isLegacyPayload(local.payload)) { snapshot = { ...local, payload: await encryptVault(password, local.salt), pending: true }; await putLocal(vaultKey(user.id), snapshot); } showApp();
    if (!remote) await syncNow();
    else if (remote.revision === local.revision && remote.salt === local.salt && remote.payload === local.payload) { snapshot.pending = false; await putLocal(vaultKey(user.id), snapshot); status("Turso ile eşitlendi · revizyon " + remote.revision); }
    else if (remote.revision === local.revision) await syncNow();
    else { await putLocal("conflict:" + user.id, remote); status("Eşitleme çakışması · iki kopya korundu", "conflict"); toast("Bulut ve yerel kasa farklı. İkisi de korundu."); }
  } else if (remote) { snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false }; vault = await decryptEnvelope(remote.payload, password, remote.salt); if (isLegacyPayload(remote.payload)) { snapshot.payload = await encryptVault(password, remote.salt); snapshot.pending = true; } await putLocal(vaultKey(user.id), snapshot); showApp(); if (snapshot.pending) await syncNow(); else status("Turso doğrulandı · revizyon " + remote.revision); }
  else { if (local) await putLocal("unimported-vault:" + user.id + ":" + crypto.randomUUID(), local); const salt = b64(randomBytes(16)); await deriveVaultKey(password, salt, ITERATIONS); snapshot = { salt, payload: await encryptVault(password, salt), revision: 0, pending: true }; vault = { Entries: [], Groups: ["Kişisel", "Alışveriş", "Aile", "Sosyal medya"] }; await putLocal(vaultKey(user.id), snapshot); showApp(); if (local) toast("Önceki yerel kasa aktarılmadı; şifreli kopyası bu tarayıcıda saklandı."); await syncNow(); }
  startSyncLoop();
}
async function applyPasswordChangeLocally(password, salt, payload, revision) {
  masterPassword = password;
  snapshot = { salt, payload, revision, pending: false };
  try { await putLocal(vaultKey(user.id), snapshot); await cacheOfflineVerifier(password); return null; }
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
  const oldPassword = masterPassword, oldSnapshot = snapshot;
  let newSalt = "", newPayload = "", committed = false, recoveryError = null, localError = null;
  button.disabled = true; syncing = true; $("passwordChangeMessage").textContent = "Kasa yeni parolayla şifreleniyor…";
  try {
    newSalt = b64(randomBytes(16));
    await deriveVaultKey(newPassword, newSalt, ITERATIONS);
    newPayload = await encryptVault(newPassword, newSalt);
    const result = await api("/api/password/change", { method: "POST", body: JSON.stringify({ currentPassword, newPassword, salt: newSalt, payload: newPayload, expectedRevision: oldSnapshot.revision }) });
    committed = true;
    localError = await applyPasswordChangeLocally(newPassword, newSalt, newPayload, result.revision);
  } catch (error) {
    if (!committed && newPayload && !(error.status >= 400 && error.status < 500) && error.status !== 503) {
      try {
        const remote = (await api("/api/vault")).vault;
        if (remote && remote.salt === newSalt && remote.payload === newPayload) {
          committed = true;
          localError = await applyPasswordChangeLocally(newPassword, newSalt, newPayload, remote.revision);
        } else if (!remote || remote.revision !== oldSnapshot.revision || remote.salt !== oldSnapshot.salt || remote.payload !== oldSnapshot.payload) recoveryError = new Error("Sunucudaki kasa ne eski ne de gönderilen yeni kopyayla eşleşiyor.");
      } catch (verificationError) { recoveryError = verificationError; }
    }
    if (!committed) {
      try { await deriveVaultKey(oldPassword, oldSnapshot.salt, ITERATIONS); }
      catch (restoreError) { const text = "Parola değişikliği tamamlanamadı ve mevcut oturum anahtarı geri yüklenemedi: " + restoreError.message; logout(); message(text); return; }
      $("passwordChangeMessage").textContent = recoveryError ? "Parola değişikliğinin sunucuda tamamlanıp tamamlanmadığı doğrulanamadı. Oturumu kapatma; bağlantıdan sonra yeni parolayla giriş yapmayı dene. Ayrıntı: " + error.message + " / " + recoveryError.message : error.message;
    }
  } finally {
    button.disabled = false; syncing = false;
    $("currentMasterPassword").value = ""; $("newMasterPassword").value = ""; $("confirmMasterPassword").value = "";
  }
  if (committed) {
    $("passwordChangeDialog").close();
    status("Ana parola değiştirildi · revizyon " + snapshot.revision);
    toast(localError ? "Parola değişti; çevrimdışı kopya güncellenemedi. Yeniden çevrimiçi giriş yap." : "Ana parola başarıyla değiştirildi.");
  }
}
async function doLogin(event) { event.preventDefault(); const name = $("loginUser").value, password = $("loginPassword").value; if (!password) return; const device = await getLocal(deviceKeyName(name)); if (!device?.privateKey) { message("Bu tarayıcı onaylı değil. Yeni cihazı eşleştir veya ilk cihaz kurulumunu yap."); return; } $("loginForm").querySelector("button[type=submit]").disabled = true; message("Cihaz doğrulanıyor…", false); try { await onlineLogin(name, password); $("loginPassword").value = ""; } catch (e) { if (e.status === 401 || e.status === 429 || e.code === "DEVICE_UNAPPROVED") { message(e.message); } else { try { await localOfflineLogin(name, password); $("loginPassword").value = ""; } catch (offlineError) { message(navigator.onLine ? e.message : offlineError.message); } } } finally { $("loginForm").querySelector("button[type=submit]").disabled = false; } }
async function persistVault() { if (!masterPassword) throw new Error("Oturum anahtarı yok; yeniden giriş yap."); const payload = await encryptVault(masterPassword, snapshot.salt); snapshot = { salt: snapshot.salt, payload, revision: snapshot.revision, pending: true }; await putLocal(vaultKey(user.id), snapshot); status("Yerel kayıt kaydedildi · eşitleme bekliyor", "pending"); renderEntries(); if (navigator.onLine) await syncNow(); }
async function syncNow() { if (!user || !snapshot || syncing || !navigator.onLine) return; syncing = true; try { const result = await api("/api/vault"); if (result.userId !== user.id) { logout(); message("Sunucu oturumu bu hesapla uyuşmuyor. Yeniden giriş yap."); return; } const remote = result.vault;
    if (!remote) { const write = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: 0 }) }); snapshot = { ...snapshot, revision: write.current.revision, pending: false }; await putLocal(vaultKey(user.id), snapshot); status("Turso doğrulandı · revizyon " + snapshot.revision); return; }
    if (snapshot.pending) {
      if (snapshot.forcePush) { const pushed = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: snapshot.revision }) }); const next = { ...snapshot, revision: pushed.current.revision, pending: false }; delete next.forcePush; snapshot = next; await putLocal(vaultKey(user.id), snapshot); status("Bu cihazdaki kopya Turso’ya yazıldı · revizyon " + snapshot.revision); return; }
      if (remote.revision === snapshot.revision && remote.salt === snapshot.salt && remote.payload === snapshot.payload) { snapshot = { ...snapshot, pending: false }; await putLocal(vaultKey(user.id), snapshot); status("Turso doğrulandı · revizyon " + remote.revision); return; }
      if (remote.revision !== snapshot.revision || remote.salt !== snapshot.salt || remote.payload !== snapshot.payload) { await putLocal("conflict:" + user.id, remote); status("Eşitleme çakışması · yerel veri korundu", "conflict"); toast("Bulut kopyası çakışma kaydı olarak saklandı."); setTimeout(showConflictPrompt, 0); return; }
      const pushed = await api("/api/vault", { method: "PUT", body: JSON.stringify({ salt: snapshot.salt, payload: snapshot.payload, expectedRevision: snapshot.revision }) }); snapshot = { ...snapshot, revision: pushed.current.revision, pending: false }; await putLocal(vaultKey(user.id), snapshot); status("Turso yazımı doğrulandı · revizyon " + snapshot.revision); return;
    }
    if (remote.revision > snapshot.revision) { vault = await decryptEnvelope(remote.payload, masterPassword, remote.salt); snapshot = { salt: remote.salt, payload: remote.payload, revision: remote.revision, pending: false }; if (isLegacyPayload(remote.payload)) { snapshot.payload = await encryptVault(masterPassword, remote.salt); snapshot.pending = true; } await putLocal(vaultKey(user.id), snapshot); renderGroups(); renderEntries(); showDetails(null); status(snapshot.pending ? "Eski kasa biçimi yükseltiliyor" : "Turso’dan güncellendi · revizyon " + remote.revision); if (snapshot.pending) setTimeout(syncNow, 100); }
    else if (remote.revision === snapshot.revision && remote.payload === snapshot.payload) status("Turso doğrulandı · revizyon " + remote.revision);
    else if (remote.revision < snapshot.revision) { await putLocal("conflict:" + user.id, remote); status("Turso eski sürüm döndürdü · yerel veri korundu", "conflict"); setTimeout(showConflictPrompt, 0); }
  } catch (e) { if (e.status === 401) { logout(); message("Oturum sona erdi veya bu cihazın izni kaldırıldı. Yeniden giriş yap."); } else status(navigator.onLine ? "Eşitleme hatası · yerel veri korundu" : "Çevrimdışı · eşitleme bekliyor", "pending"); } finally { syncing = false; } }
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
  const haystack = [
    entry.Title,
    entry.Username,
    entry.Url,
    entry.Group,
    entry.Notes,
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

function setActiveNav() {
  document.querySelectorAll(".nav-item[data-view]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === currentView);
  });
}

function renderGroups() {
  const list = $("groupList");
  list.replaceChildren();
  const all = document.createElement("button");
  all.className = "group-item" + (currentView === "all" && !currentGroup ? " active" : "");
  all.textContent = "•　Tüm kayıtlar";
  all.onclick = () => { currentView = "all"; currentGroup = ""; setActiveNav(); renderGroups(); renderEntries(); };
  list.append(all);
  for (const name of vault.Groups || []) {
    const b = document.createElement("button");
    b.className = "group-item" + (currentView === "all" && currentGroup === name ? " active" : "");
    b.textContent = "•　" + name;
    b.onclick = () => { currentView = "all"; currentGroup = name; setActiveNav(); renderGroups(); renderEntries(); };
    list.append(b);
  }
}

function renderEntries() {
  const list = $("entries"), q = $("searchInput").value;
  list.replaceChildren();
  let rows = (vault.Entries || []).filter(e => {
    if (currentView === "trash") return !!e.DeletedAt;
    if (e.DeletedAt) return false;
    if (currentView === "archive") return !!e.Archived;
    if (e.Archived) return false;
    if (currentView === "favorites") return !!e.Favorite;
    return !currentGroup || e.Group === currentGroup;
  });
  if (q.trim()) rows = rows.filter(e => matchesSearchQuery(e, q));
  rows = sortEntries(rows, currentSort);
  const titleMap = { favorites: "Favoriler", archive: "Arşiv", trash: "Son silinenler" };
  $("listTitle").textContent = q.trim() ? "Arama sonuçları" : (titleMap[currentView] || currentGroup || "Tüm öğeler");
  $("entryCount").textContent = rows.length;
  $("emptyList").classList.toggle("hidden", rows.length > 0);
  $("emptyTrash").classList.toggle("hidden", !(currentView === "trash" && (vault.Entries || []).some(e => e.DeletedAt)));
  for (const item of rows) {
    const row = document.createElement("button");
    row.className = "entry-row" + (currentId === item.Id ? " selected" : "");
    const icon = document.createElement("span");
    icon.className = "entry-icon";
    icon.textContent = (item.Title || "?").slice(0, 2).toLocaleUpperCase("tr-TR");
    const data = document.createElement("span");
    data.className = "entry-copy";
    const title = document.createElement("strong");
    title.textContent = (item.Favorite && !item.DeletedAt ? "★ " : "") + item.Title;
    const sub = document.createElement("small");
    sub.textContent = item.Username || item.Group || "";
    data.append(title, sub);
    row.append(icon, data);
    row.onclick = () => showDetails(item);
    list.append(row);
  }
}

function showDetails(entry) {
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
  const top = document.createElement("div");
  top.className = "detail-header";
  const badge = document.createElement("span");
  badge.className = "detail-icon";
  badge.textContent = (entry.Title || "?").slice(0, 2).toLocaleUpperCase("tr-TR");
  const title = document.createElement("h1");
  title.textContent = entry.Title;
  top.append(badge, title);
  if (!entry.DeletedAt) {
    const edit = document.createElement("button");
    edit.className = "secondary";
    edit.textContent = "Düzenle";
    edit.onclick = () => openEditor(entry);
    top.append(edit);
  }
  pane.append(top);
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
  pane.append(
    field("Kullanıcı adı", entry.Username, { label: "Kullanıcı adı" }),
    field("Parola", entry.Password, { secret: true, label: "Parola" }),
    field("Web adresi", entry.Url, { url: true, label: "Web adresi" }),
    field("Grup", entry.Group, { copyable: false }),
    field("Notlar", entry.Notes, { multiline: true, label: "Notlar" })
  );
  const actions = document.createElement("div");
  actions.className = "detail-actions";
  if (entry.DeletedAt) {
    const restore = document.createElement("button");
    restore.className = "primary detail-action";
    restore.textContent = "Geri yükle";
    restore.onclick = async () => { entry.DeletedAt = null; entry.UpdatedAt = new Date().toISOString(); await persistVault(); toast("Kayıt geri yüklendi."); showDetails(entry); };
    const purge = document.createElement("button");
    purge.className = "danger detail-action";
    purge.textContent = "Kalıcı olarak sil";
    purge.onclick = async () => { if (!confirm("Bu kayıt kalıcı olarak silinecek. Devam edilsin mi?")) return; vault.Entries = vault.Entries.filter(x => x.Id !== entry.Id); currentId = null; await persistVault(); toast("Kayıt kalıcı olarak silindi."); showDetails(null); };
    actions.append(restore, purge);
  } else {
    const fav = document.createElement("button");
    fav.className = "secondary detail-action";
    fav.textContent = entry.Favorite ? "★ Favorilerden çıkar" : "☆ Favorilere ekle";
    fav.onclick = async () => { entry.Favorite = !entry.Favorite; entry.UpdatedAt = new Date().toISOString(); await persistVault(); showDetails(entry); };
    const archive = document.createElement("button");
    archive.className = "secondary detail-action";
    archive.textContent = entry.Archived ? "Arşivden çıkar" : "Arşivle";
    archive.onclick = async () => { entry.Archived = !entry.Archived; entry.UpdatedAt = new Date().toISOString(); await persistVault(); toast(entry.Archived ? "Kayıt arşivlendi." : "Kayıt arşivden çıkarıldı."); showDetails(null); };
    const del = document.createElement("button");
    del.className = "danger detail-action";
    del.textContent = "Son silinenlere taşı";
    del.onclick = async () => { entry.DeletedAt = new Date().toISOString(); entry.Favorite = false; currentId = null; await persistVault(); toast("Kayıt son silinenlere taşındı."); showDetails(null); };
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
    revealBtn.onclick = () => { revealed = !revealed; revealBtn.textContent = revealed ? "Gizle" : "Göster"; renderValue(); };
    const largeBtn = document.createElement("button");
    largeBtn.type = "button";
    largeBtn.className = "mini-btn";
    largeBtn.textContent = "Büyük";
    largeBtn.onclick = () => openLargeType(value);
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "mini-btn";
    copyBtn.textContent = "Kopyala";
    copyBtn.onclick = () => copySecret(value, options.label || label);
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

function openEditor(entry) {
  const form = $("entryForm");
  form.reset();
  $("entryId").value = entry ? entry.Id : "";
  $("editorTitle").textContent = entry ? "Kaydı düzenle" : "Yeni kayıt";
  $("title").value = entry?.Title || "";
  $("username").value = entry?.Username || "";
  $("password").value = entry?.Password || "";
  $("password").type = "password";
  $("toggleEditorPassword").textContent = "Göster";
  $("url").value = entry?.Url || "";
  $("tags").value = Array.isArray(entry?.Tags) ? entry.Tags.join(", ") : "";
  $("notes").value = entry?.Notes || "";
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
  const nextPassword = $("password").value;
  const entry = {
    Id: id || crypto.randomUUID(),
    Title: $("title").value.trim(),
    Username: $("username").value,
    Password: nextPassword,
    Url: $("url").value.trim(),
    Notes: $("notes").value,
    Group: $("groupSelect").value,
    Tags: parseTags($("tags").value),
    Favorite: previous ? !!previous.Favorite : false,
    Archived: previous ? !!previous.Archived : false,
    DeletedAt: previous ? previous.DeletedAt : null,
    CreatedAt: previous?.CreatedAt || now,
    UpdatedAt: now,
    PasswordChangedAt: !previous ? (nextPassword ? now : null) : (previous.Password !== nextPassword ? now : (previous.PasswordChangedAt || null))
  };
  if (!entry.Title) return;
  const existing = vault.Entries.findIndex(x => x.Id === id);
  if (existing >= 0) vault.Entries[existing] = entry;
  else vault.Entries.unshift(entry);
  $("editorDialog").close();
  await persistVault();
  showDetails(entry);
}

async function emptyTrashNow() {
  const count = (vault.Entries || []).filter(e => e.DeletedAt).length;
  if (!count) return;
  if (!confirm(`Son silinenlerdeki ${count} kayıt kalıcı olarak silinecek. Devam edilsin mi?`)) return;
  vault.Entries = vault.Entries.filter(e => !e.DeletedAt);
  if (currentId && !vault.Entries.some(e => e.Id === currentId)) currentId = null;
  await persistVault();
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

async function addGroup() { const name = prompt("Yeni grup adı:"); if (!name?.trim()) return; if (vault.Groups.some(g => g.toLocaleLowerCase("tr-TR") === name.trim().toLocaleLowerCase("tr-TR"))) { toast("Bu grup zaten var."); return; } vault.Groups.push(name.trim()); await persistVault(); renderGroups(); }
async function removeGroup() { if (!currentGroup) { toast("Önce silmek istediğin grubu seç."); return; } if (vault.Groups.length < 2) { toast("En az bir grup kalmalı."); return; } const replacement = vault.Groups.find(g => g !== currentGroup); if (!confirm(`“${currentGroup}” grubu silinsin mi? İçindeki kayıtlar “${replacement}” grubuna taşınacak.`)) return; vault.Entries.forEach(e => { if (e.Group === currentGroup) e.Group = replacement; }); vault.Groups = vault.Groups.filter(g => g !== currentGroup); currentGroup = replacement; await persistVault(); renderGroups(); }
function logout(inactive = false) { const request = api("/api/logout", { method: "POST", body: "{}" }).catch(() => {}); sessionStorage.removeItem("kasa-session-password"); closeApp(); if (inactive) message("Kasa 10 dakika işlem yapılmadığı için kilitlendi.", false); return request; }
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
  $("closeDevices").onclick = () => { $("deviceAdminPassword").value = ""; $("devicesDialog").close(); };
  $("approveDevice").onclick = approvePairingCode;
  for (const eventName of ["pointerdown", "keydown", "input", "touchstart"]) document.addEventListener(eventName, resetIdleLock, { passive: true });
  document.addEventListener("visibilitychange", () => { if (!document.hidden && user) pingSession(); });
  $("chooseLater").onclick = () => $("conflictDialog").close();
  $("chooseLocal").onclick = () => resolveConflict(true);
  $("chooseRemote").onclick = () => resolveConflict(false);
  $("newEntry").onclick = () => openEditor(null);
  $("entryForm").addEventListener("submit", saveEntry);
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
  document.querySelectorAll(".nav-item[data-view]").forEach(b => b.onclick = () => { currentView = b.dataset.view; currentGroup = ""; setActiveNav(); renderGroups(); renderEntries(); showDetails(null); });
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
  window.addEventListener("beforeunload", () => { if (clipboardTimer) clearTimeout(clipboardTimer); });
  wireShortcuts();
}
function wirePasswordChange() { $("passwordManagement").onclick = openPasswordChange; $("passwordChangeForm").addEventListener("submit", changeMasterPassword); $("closePasswordChange").onclick = $("cancelPasswordChange").onclick = () => { $("passwordChangeForm").reset(); $("passwordChangeMessage").textContent = ""; $("passwordChangeDialog").close(); }; }
function wireResilience() {
  $("recoverAccount").onclick = () => { $("recoveryMessage").textContent = ""; $("recoveryDialog").showModal(); };
  $("recoveryForm").addEventListener("submit", recoverAccount);
  $("closeRecovery").onclick = $("cancelRecovery").onclick = () => { $("recoveryForm").reset(); $("recoveryMessage").textContent = ""; $("recoveryDialog").close(); };
  $("exportVault").onclick = exportEncryptedVault;
  $("importVault").onclick = () => $("importVaultFile").click();
  $("importVaultFile").onchange = () => importEncryptedVault($("importVaultFile").files?.[0]).finally(() => { $("importVaultFile").value = ""; });
  $("historyVault").onclick = openVaultHistory;
  $("closeHistory").onclick = () => $("historyDialog").close();
}
async function init() { try { await openDb(); } catch { message("Bu tarayıcı yerel şifreli depolamayı açamadı."); } wire(); wirePasswordChange(); wireResilience(); if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("/sw.js").catch(() => {}); }
init();
