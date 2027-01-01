"use strict";

// Kasa Web API. Run behind an HTTPS reverse proxy in production.
// All passwords and Turso credentials are supplied through environment variables.
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { URL } = require("node:url");

const {
  KDF_ITERATIONS,
  isExactBase64,
  parsePasswordHash,
  verifyPassword,
  verifyAuthKeyV2,
  verifyAuthCredential,
  createPasswordHash,
  createAuthV2Hash,
  authHashTag
} = require("./lib/auth-hash");
const { fetchHibpRange } = require("./lib/hibp");
const {
  parseAuthenticatorData,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion
} = require("./lib/webauthn");

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || (process.env.NODE_ENV === "production" ? "0.0.0.0" : "127.0.0.1");
const PUBLIC_ORIGIN = new URL(process.env.APP_ORIGIN || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`).origin;
const SESSION_SECRET = process.env.SESSION_SECRET || "";
function parseBoundedMinutes(raw, fallback, min, max) {
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}
const SESSION_IDLE_MINUTES = parseBoundedMinutes(process.env.SESSION_IDLE_MINUTES, 15, 1, 60);
const SESSION_MAX_MINUTES = parseBoundedMinutes(process.env.SESSION_MAX_MINUTES, 480, SESSION_IDLE_MINUTES, 720);
const SESSION_MS = SESSION_IDLE_MINUTES * 60 * 1000;
const ABSOLUTE_SESSION_MS = SESSION_MAX_MINUTES * 60 * 1000;
const MAX_SESSIONS = 384;
const MAX_SESSIONS_PER_USER = 10;
const MAX_PASSKEY_CHALLENGES_PER_USER = 64;
const MAX_PASSKEYS_PER_USER = 10;
const MAX_DEVICE_CHALLENGES_PER_USER = 64;
const MAX_DEVICES_PER_USER = 25;
const MAX_LOGIN_FAILURES = 2048;
const sessions = new Map();
const loginFailures = new Map();
const deviceChallenges = new Map();
const devicePairAttempts = new Map();
const requestWindows = new Map();
const users = {
  alper: { id: "default", hash: process.env.ALPER_PASSWORD_HASH || "", url: process.env.ALPER_WEB_TURSO_URL || "", token: process.env.ALPER_WEB_TURSO_TOKEN || "", setupCode: process.env.ALPER_DEVICE_SETUP_CODE || "" },
  "yarımgötdodo": { id: "user-yarim", hash: process.env.DODO_PASSWORD_HASH || "", url: process.env.DODO_WEB_TURSO_URL || "", token: process.env.DODO_WEB_TURSO_TOKEN || "", setupCode: process.env.DODO_DEVICE_SETUP_CODE || "" },
  qorvena: { id: "user-qorvena", hash: process.env.QORVENA_PASSWORD_HASH || "", url: process.env.QORVENA_WEB_TURSO_URL || "", token: process.env.QORVENA_WEB_TURSO_TOKEN || "", setupCode: process.env.QORVENA_DEVICE_SETUP_CODE || "" }
};

function send(res, status, body, headers = {}) {
  const data = Buffer.from(JSON.stringify(body));
  const security = securityHeaders();
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": data.length, "Cache-Control": "no-store, private", "Pragma": "no-cache", "Vary": "Origin, Cookie", ...security, ...headers });
  res.end(data);
}
function securityHeaders() {
  const headers = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp", "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=()", "Content-Security-Policy": "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; manifest-src 'self'" };
  if (PUBLIC_ORIGIN.startsWith("https://")) headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
  return headers;
}
function sessionCookieName() { return PUBLIC_ORIGIN.startsWith("https://") ? "__Host-kasa_sid" : "kasa_sid"; }
function cookie(req, name) { const part = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "=")); if (!part) return ""; try { return decodeURIComponent(part.slice(name.length + 1)); } catch { return ""; } }
function cookieFlags(maxAge = SESSION_MS) {
  const secs = Math.max(0, Math.floor(maxAge / 1000));
  const expiry = secs === 0 ? "; Expires=Thu, 01 Jan 1970 00:00:00 GMT" : "";
  return `Path=/; HttpOnly; SameSite=Strict; Max-Age=${secs}${expiry}${PUBLIC_ORIGIN.startsWith("https://") ? "; Secure" : ""}`;
}
function checkOrigin(req) { const origin = req.headers.origin; const site = req.headers["sec-fetch-site"]; return !!origin && origin === PUBLIC_ORIGIN && (!site || site === "same-origin" || site === "none"); }
function clientAddress(req) {
  return req.socket.remoteAddress || "unknown";
}
function pruneLoginFailures(now) {
  for (const [key, record] of loginFailures) if (record.lastAttempt + 15 * 60 * 1000 < now) loginFailures.delete(key);
  if (loginFailures.size >= MAX_LOGIN_FAILURES) {
    const oldest = [...loginFailures.entries()].sort((a, b) => a[1].lastAttempt - b[1].lastAttempt);
    for (let i = 0; i <= oldest.length - MAX_LOGIN_FAILURES; i++) loginFailures.delete(oldest[i][0]);
  }
}
async function loadPersistentFailure(user, bucket) {
  if (!user?.url || !user.token) return null;
  try {
    const result = await sql(user, "SELECT failures,until_ms,last_attempt_ms FROM kasa_login_failures WHERE bucket=?", [arg("text", bucket)]);
    const row = result.rows?.[0];
    return row ? { count: Number(cell(row[0]) || 0), until: Number(cell(row[1]) || 0), lastAttempt: Number(cell(row[2]) || 0) } : null;
  } catch { return null; }
}
async function savePersistentFailure(user, bucket, record) {
  if (!user?.url || !user.token) return;
  try { await sql(user, "INSERT INTO kasa_login_failures(bucket,failures,until_ms,last_attempt_ms) VALUES(?,?,?,?) ON CONFLICT(bucket) DO UPDATE SET failures=excluded.failures,until_ms=excluded.until_ms,last_attempt_ms=excluded.last_attempt_ms", [arg("text", bucket), arg("integer", record.count), arg("integer", record.until || 0), arg("integer", record.lastAttempt || 0)]); } catch {}
}
async function deletePersistentFailure(user, bucket) {
  if (!user?.url || !user.token) return;
  try { await sql(user, "DELETE FROM kasa_login_failures WHERE bucket=?", [arg("text", bucket)]); } catch {}
}
function allowRequestWindow(key, limit, windowMs, now = Date.now()) {
  for (const [entry, record] of requestWindows) if (record.until <= now) requestWindows.delete(entry);
  while (requestWindows.size >= 1024 && !requestWindows.has(key)) requestWindows.delete(requestWindows.keys().next().value);
  let record = requestWindows.get(key);
  if (!record || record.until <= now) {
    record = { count: 0, until: now + windowMs };
    requestWindows.set(key, record);
  }
  if (record.count >= limit) return false;
  record.count++;
  return true;
}
function allowPairRequest(key, now) {
  for (const [entry, record] of devicePairAttempts) if (record.expiresAt < now) devicePairAttempts.delete(entry);
  while (devicePairAttempts.size >= 512) devicePairAttempts.delete(devicePairAttempts.keys().next().value);
  const record = devicePairAttempts.get(key);
  if (record && record.count >= 5 && record.expiresAt > now) return false;
  if (!record || record.expiresAt <= now) devicePairAttempts.set(key, { count: 1, expiresAt: now + 10 * 60 * 1000 });
  else record.count++;
  return true;
}
function bodyJson(req, max = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0, chunks = [], rejected = false;
    req.on("data", chunk => { size += chunk.length; if (size > max) { if (!rejected) { rejected = true; reject(Object.assign(new Error("İstek boyutu sınırı aşıldı."), { status: 413 })); } return; } chunks.push(chunk); });
    req.on("end", () => {
      if (rejected) return;
      let parsed;
      try { parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return reject(Object.assign(new Error("Geçersiz JSON."), { status: 400 })); }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return reject(Object.assign(new Error("Geçersiz JSON nesnesi."), { status: 400 }));
      resolve(parsed);
    });
    req.on("error", reject);
  });
}
const RP_ID = new URL(PUBLIC_ORIGIN).hostname;
const passkeyChallenges = new Map();
function dummyAuthSalt(username) {
  return crypto.createHmac("sha256", SESSION_SECRET || "kasa-dummy-auth-params").update("auth-salt:" + String(username || "")).digest().subarray(0, 16).toString("base64");
}
function issuePasskeyChallenge(username, purpose) {
  const now = Date.now();
  for (const [id, rec] of passkeyChallenges) if (rec.expiresAt <= now) passkeyChallenges.delete(id);
  const perUser = [...passkeyChallenges.entries()].filter(([, rec]) => rec.username === username);
  while (perUser.length >= MAX_PASSKEY_CHALLENGES_PER_USER) { const [oldId] = perUser.shift(); passkeyChallenges.delete(oldId); }
  while (passkeyChallenges.size >= 512) passkeyChallenges.delete(passkeyChallenges.keys().next().value);
  const challengeId = crypto.randomBytes(24).toString("base64url");
  const challenge = crypto.randomBytes(32).toString("base64url");
  passkeyChallenges.set(challengeId, { username, purpose, challenge, expiresAt: now + 5 * 60 * 1000 });
  return { challengeId, challenge, rpId: RP_ID };
}
function consumePasskeyChallenge(challengeId, username, purpose) {
  const now = Date.now();
  if (typeof challengeId !== "string") return null;
  const rec = passkeyChallenges.get(challengeId);
  passkeyChallenges.delete(challengeId);
  if (!rec || rec.expiresAt <= now || rec.username !== username || rec.purpose !== purpose) return null;
  return rec.challenge;
}
async function listPasskeys(user) {
  if (!user?.url || !user.token) return [];
  try {
    const result = await sql(user, "SELECT id,name,public_key_spki,sign_count,transports,created_at,last_used_at FROM kasa_passkeys WHERE user_id=? ORDER BY created_at DESC", [arg("text", user.id)]);
    return (result.rows || []).map(row => {
      let transports = [];
      try { const parsed = JSON.parse(cell(row[4]) || "[]"); if (Array.isArray(parsed)) transports = parsed.filter(t => typeof t === "string"); } catch {}
      return { id: cell(row[0]), name: cell(row[1]), publicKeySpki: cell(row[2]), signCount: Number(cell(row[3]) || 0), transports, createdAt: cell(row[5]), lastUsedAt: cell(row[6]) };
    });
  } catch (err) {
    if (/no such table:\s*kasa_passkeys/i.test(String(err?.logDetail || ""))) return [];
    throw err;
  }
}
const DUMMY_PASSWORD_HASH = "pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
async function authorized(req, options = {}) {
  if (!SESSION_SECRET || Buffer.byteLength(SESSION_SECRET, "utf8") < 32) return null;
  const touch = options.touch !== false;
  const packed = cookie(req, sessionCookieName()).split(".");
  if (packed.length !== 2) return null;
  const [sid, signature] = packed;
  if (!/^[A-Za-z0-9_-]{43}$/.test(sid) || !/^[A-Za-z0-9_-]{43}$/.test(signature)) return null;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(sid).digest("base64url");
  if (signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
  const now = Date.now();
  let session = sessions.get(sid);
  if (!session) {
    for (const [accountName, account] of Object.entries(users)) {
      if (!account.url || !account.token) continue;
      try {
        const result = await sql(account, "SELECT user_id,username,device_id,created_at,expires_at,absolute_expires_at FROM kasa_sessions WHERE sid=?", [arg("text", sid)]);
        const row = result.rows?.[0];
        if (row) {
          const rowUserId = cell(row[0]);
          const rowUsername = cell(row[1]);
          if (rowUserId !== account.id || rowUsername !== accountName) continue;
          session = { username: rowUsername, userId: rowUserId, deviceId: cell(row[2]), createdAt: Number(cell(row[3])), expires: Number(cell(row[4])), absoluteExpires: Number(cell(row[5])) };
          while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
          sessions.set(sid, session);
          break;
        }
      } catch {}
    }
  }
  const absoluteExpires = session ? (session.absoluteExpires ?? session.createdAt + ABSOLUTE_SESSION_MS) : 0;
  if (!session || session.expires < now || absoluteExpires < now) {
    sessions.delete(sid);
    if (session?.userId) {
      const account = Object.values(users).find(value => value.id === session.userId);
      if (account?.url && account?.token) {
        try { await sql(account, "DELETE FROM kasa_sessions WHERE sid=?", [arg("text", sid)]); } catch {}
      }
    }
    return null;
  }
  if (touch) {
    session.expires = Math.min(now + SESSION_MS, absoluteExpires);
    if (session.userId) {
      const account = Object.values(users).find(value => value.id === session.userId);
      if (account?.url && account?.token) {
        try { await sql(account, "UPDATE kasa_sessions SET expires_at=? WHERE sid=?", [arg("integer", session.expires), arg("text", sid)]); } catch {}
      }
    }
  }
  return session;
}
function tursoEndpoint(value) {
  let text = String(value || "").trim();
  if (text.startsWith("libsql://")) text = "https://" + text.slice(9);
  if (/^https?:\/\/[^/?#]+:[0-9]+(?:[/?#]|$)/i.test(text)) throw new Error("Turso URL biçimi geçersiz.");
  const parsed = new URL(text);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.turso\.io$/i.test(parsed.hostname) || parsed.port || (parsed.pathname !== "/" && parsed.pathname !== "") || parsed.search || parsed.hash) throw new Error("Turso URL biçimi geçersiz.");
  return parsed.origin + "/v2/pipeline";
}
function arg(type, value) { return { type, value: String(value) }; }
async function sql(user, statement, args = []) {
  if (!user.url || !user.token) throw Object.assign(new Error("Bu hesap için Turso bağlantısı yapılandırılmamış."), { status: 503 });
  const response = await fetch(tursoEndpoint(user.url), {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(10000),
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + user.token },
    body: JSON.stringify({ baton: null, requests: [{ type: "execute", stmt: { sql: statement, args } }, { type: "close" }] })
  });
  if (!response.ok) throw Object.assign(new Error("Turso isteği başarısız oldu (HTTP " + response.status + ")."), { status: 502 });
  const root = await response.json();
  const first = root && Array.isArray(root.results) && root.results[0];
  if (!first || first.type !== "ok" || !first.response || !first.response.result) {
    const rawDetail = first && first.error && typeof first.error.message === "string" ? first.error.message : (first ? `type=${first.type}` : "empty-results");
    throw Object.assign(new Error("Turso SQL yanıtı doğrulanamadı."), { status: 502, logDetail: rawDetail });
  }
  return first.response.result;
}
function cell(value) { if (value && typeof value === "object" && value.type === "null") return null; return value && typeof value === "object" && "value" in value ? value.value : value; }
async function fetchVault(user) {
  const result = await sql(user, "SELECT vault_salt, payload, revision FROM kasa_vault WHERE user_id = ?", [arg("text", user.id)]);
  const rows = result.rows;
  if (!Array.isArray(rows) || !rows.length) return null;
  return { salt: cell(rows[0][0]), payload: cell(rows[0][1]), revision: Number(cell(rows[0][2])) };
}
async function saveVaultHistory(user, vault, passwordHash) {
  await sql(user, "INSERT INTO kasa_vault_history(user_id,revision,vault_salt,payload,password_hash) VALUES(?,?,?,?,?) ON CONFLICT(user_id,revision) DO UPDATE SET vault_salt=excluded.vault_salt,payload=excluded.payload,password_hash=excluded.password_hash,created_at=CURRENT_TIMESTAMP", [arg("text", user.id), arg("integer", vault.revision), arg("text", vault.salt), arg("text", vault.payload), arg("text", passwordHash || "")]);
  await sql(user, "DELETE FROM kasa_vault_history WHERE user_id=? AND revision NOT IN (SELECT revision FROM kasa_vault_history WHERE user_id=? ORDER BY revision DESC LIMIT 50)", [arg("text", user.id), arg("text", user.id)]);
}
async function fetchVaultHistory(user) {
  const result = await sql(user, "SELECT revision,created_at FROM kasa_vault_history WHERE user_id=? ORDER BY revision DESC LIMIT 50", [arg("text", user.id)]);
  return (result.rows || []).map(row => ({ revision: Number(cell(row[0])), createdAt: cell(row[1]) }));
}
async function fetchHistorySnapshot(user, revision) {
  const result = await sql(user, "SELECT revision,vault_salt,payload,password_hash FROM kasa_vault_history WHERE user_id=? AND revision=?", [arg("text", user.id), arg("integer", revision)]);
  const row = result.rows?.[0];
  return row ? { revision: Number(cell(row[0])), salt: cell(row[1]), payload: cell(row[2]), passwordHash: cell(row[3]) } : null;
}
function canRestoreHistorySnapshot(historic, currentPasswordHash) {
  if (!historic) return false;
  if (historic.passwordHash === null || historic.passwordHash === undefined) return true;
  if (historic.passwordHash === "") return false;
  return historic.passwordHash === currentPasswordHash;
}
async function getAccountPasswordHash(user) {
  if (!user.url || !user.token) return user.hash;
  const result = await sql(user, "SELECT password_hash FROM kasa_vault WHERE user_id = ?", [arg("text", user.id)]);
  const storedHash = cell(result.rows?.[0]?.[0]);
  return typeof storedHash === "string" && storedHash ? storedHash : user.hash;
}
async function getStoredPasswordHashState(user) {
  if (!user.url || !user.token) return { storedHash: null, effectiveHash: user.hash };
  const result = await sql(user, "SELECT password_hash FROM kasa_vault WHERE user_id = ?", [arg("text", user.id)]);
  const row = result.rows?.[0];
  if (!row) return { missingVault: true, storedHash: null, effectiveHash: user.hash };
  const raw = cell(row[0]);
  const storedHash = typeof raw === "string" && raw ? raw : null;
  return { missingVault: false, storedHash, effectiveHash: storedHash || user.hash };
}
function resolveClientIterations(submitted, currentHash) {
  const parsedCurrent = currentHash ? parsePasswordHash(currentHash) : null;
  const minIter = Math.max(KDF_ITERATIONS, parsedCurrent?.mode === "v2" ? parsedCurrent.clientIterations : 0);
  if (submitted === undefined || submitted === null) return minIter;
  const next = Number(submitted);
  if (!Number.isInteger(next) || next < minIter || next > 2000000) {
    throw Object.assign(new Error("Güvenlik düşürme (downgrade) engellendi: Auth v2 iterasyon sayısı azaltılamaz."), { status: 409 });
  }
  return next;
}
async function upgradeAuthHashSafely(account, expectedStoredHash, nextHash) {
  const result = expectedStoredHash
    ? await sql(account, "UPDATE kasa_vault SET password_hash=? WHERE user_id=? AND password_hash=?", [arg("text", nextHash), arg("text", account.id), arg("text", expectedStoredHash)])
    : await sql(account, "UPDATE kasa_vault SET password_hash=? WHERE user_id=? AND (password_hash IS NULL OR password_hash='')", [arg("text", nextHash), arg("text", account.id)]);
  if (Number(result.affected_row_count) !== 1) return { conflict: true };
  const verified = await sql(account, "SELECT password_hash FROM kasa_vault WHERE user_id=?", [arg("text", account.id)]);
  const actualHash = cell(verified.rows?.[0]?.[0]);
  if (actualHash !== nextHash) throw Object.assign(new Error("Auth v2 güncellemesi sonrası doğrulama başarısız oldu."), { status: 502 });
  return { conflict: false };
}
async function loadEffectiveFailure(user, bucket, now) {
  pruneLoginFailures(now);
  const mem = loginFailures.get(bucket) || { count: 0, until: 0 };
  const persisted = user ? await loadPersistentFailure(user, bucket) : null;
  if (persisted && persisted.lastAttempt > (mem.lastAttempt || 0)) loginFailures.set(bucket, persisted);
  return loginFailures.get(bucket) || mem;
}
async function recordActionFailure(user, bucket, record, now) {
  record.count = (record.count || 0) + 1;
  record.lastAttempt = now;
  if (record.count >= 6) { record.count = 0; record.until = now + 5 * 60 * 1000; }
  loginFailures.set(bucket, record);
  if (user) await savePersistentFailure(user, bucket, record);
}
async function clearActionFailure(user, bucket) {
  loginFailures.delete(bucket);
  if (user) await deletePersistentFailure(user, bucket);
}
function validDeviceId(value) { return typeof value === "string" && /^[A-Za-z0-9_-]{32,64}$/.test(value); }
function validDeviceName(value) { return typeof value === "string" && value.trim().length > 0 && value.length <= 80; }
function importDevicePublicKey(value) {
  try {
    if (!value || value.kty !== "EC" || value.crv !== "P-256" || typeof value.x !== "string" || typeof value.y !== "string" || "d" in value) return null;
    const key = crypto.createPublicKey({ key: value, format: "jwk" });
    return key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails.namedCurve === "prime256v1" ? key : null;
  } catch { return null; }
}
function consumeDeviceChallenge(id, username, deviceId, purpose, signature, publicKey) {
  const pending = deviceChallenges.get(id);
  deviceChallenges.delete(id);
  if (!pending || pending.expiresAt < Date.now() || pending.username !== username || pending.deviceId !== deviceId || pending.purpose !== purpose || typeof signature !== "string" || !/^[A-Za-z0-9_-]{80,100}$/.test(signature)) return false;
  const key = importDevicePublicKey(publicKey);
  if (!key) return false;
  try { return crypto.verify("sha256", Buffer.from(pending.challenge, "base64url"), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url")); } catch { return false; }
}
function secretMatches(expected, submitted) {
  const provided = typeof submitted === "string" ? submitted : "";
  const a = crypto.createHash("sha256").update(String(expected || "")).digest();
  const b = crypto.createHash("sha256").update(provided).digest();
  return String(expected || "").length >= 32 && crypto.timingSafeEqual(a, b);
}
function issueDeviceChallenge(username, deviceId, purpose) {
  const now = Date.now();
  for (const [id, item] of deviceChallenges) if (item.expiresAt < now) deviceChallenges.delete(id);
  const perUser = [...deviceChallenges.entries()].filter(([, item]) => item.username === username);
  while (perUser.length >= MAX_DEVICE_CHALLENGES_PER_USER) { const [oldId] = perUser.shift(); deviceChallenges.delete(oldId); }
  while (deviceChallenges.size >= 1024) deviceChallenges.delete(deviceChallenges.keys().next().value);
  const id = crypto.randomBytes(24).toString("base64url"), challenge = crypto.randomBytes(32).toString("base64url");
  deviceChallenges.set(id, { username, deviceId, purpose, challenge, expiresAt: now + 2 * 60 * 1000 });
  return { challengeId: id, challenge };
}
async function fetchDevice(user, deviceId) {
  const result = await sql(user, "SELECT public_key, device_name, created_at, last_used_at FROM kasa_devices WHERE user_id=? AND device_id=?", [arg("text", user.id), arg("text", deviceId)]);
  const row = result.rows?.[0];
  if (!row) return null;
  return { publicKey: JSON.parse(cell(row[0])), deviceName: cell(row[1]), createdAt: cell(row[2]), lastUsedAt: cell(row[3]) };
}
async function deviceCount(user) {
  const result = await sql(user, "SELECT COUNT(*) FROM kasa_devices WHERE user_id=?", [arg("text", user.id)]);
  return Number(cell(result.rows?.[0]?.[0]) || 0);
}
async function saveDevice(user, deviceId, publicKey, deviceName, isInitial = false) {
  const result = await sql(user, "INSERT INTO kasa_devices(user_id,device_id,public_key,device_name,created_at,last_used_at,is_initial) VALUES(?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?) ON CONFLICT(user_id,device_id) DO NOTHING", [arg("text", user.id), arg("text", deviceId), arg("text", JSON.stringify(publicKey)), arg("text", deviceName.trim()), arg("integer", isInitial ? 1 : 0)]);
  return Number(result.affected_row_count) === 1;
}
async function listDevices(user) {
  const result = await sql(user, "SELECT device_id,device_name,created_at,last_used_at FROM kasa_devices WHERE user_id=? ORDER BY created_at", [arg("text", user.id)]);
  return (result.rows || []).map(row => ({ id: cell(row[0]), name: cell(row[1]), createdAt: cell(row[2]), lastUsedAt: cell(row[3]) }));
}
function sessionFingerprint(sid) {
  return crypto.createHash("sha256").update("kasa-session-fp:" + String(sid || "")).digest("hex").slice(0, 24);
}
async function listActiveSessions(user, currentSid) {
  const now = Date.now();
  const deviceNames = new Map();
  try { for (const d of await listDevices(user)) deviceNames.set(d.id, d.name); } catch {}
  const byId = new Map();
  try {
    const result = await sql(user, "SELECT sid,device_id,created_at,expires_at,absolute_expires_at FROM kasa_sessions WHERE user_id=? AND expires_at>? AND absolute_expires_at>? ORDER BY created_at DESC LIMIT 50", [arg("text", user.id), arg("integer", now), arg("integer", now)]);
    for (const row of result.rows || []) {
      const sid = cell(row[0]);
      const deviceId = cell(row[1]);
      if (!sid) continue;
      const fp = sessionFingerprint(sid);
      byId.set(fp, {
        id: fp,
        deviceId,
        deviceName: deviceNames.get(deviceId) || "Onaylı cihaz",
        createdAt: Number(cell(row[2])) || 0,
        expiresAt: Number(cell(row[3])) || 0,
        absoluteExpiresAt: Number(cell(row[4])) || 0,
        isCurrent: sid === currentSid
      });
    }
  } catch {}
  for (const [sid, session] of sessions) {
    if (session.userId !== user.id || session.expires <= now || (session.absoluteExpires || session.expires) <= now) continue;
    const fp = sessionFingerprint(sid);
    if (!byId.has(fp)) {
      byId.set(fp, {
        id: fp,
        deviceId: session.deviceId,
        deviceName: deviceNames.get(session.deviceId) || "Onaylı cihaz",
        createdAt: Number(session.createdAt || 0),
        expiresAt: Number(session.expires),
        absoluteExpiresAt: Number(session.absoluteExpires || session.expires),
        isCurrent: sid === currentSid
      });
    }
  }
  return Array.from(byId.values()).sort((a, b) => Number(b.isCurrent) - Number(a.isCurrent) || b.createdAt - a.createdAt);
}
async function revokeSessionByFingerprint(user, currentSid, fingerprint) {
  if (typeof fingerprint !== "string" || !/^[a-f0-9]{24}$/.test(fingerprint)) {
    throw Object.assign(new Error("Geçersiz oturum kimliği."), { status: 400 });
  }
  if (fingerprint === sessionFingerprint(currentSid)) {
    throw Object.assign(new Error("Aktif oturumu buradan kapatamazsın; çıkış yap."), { status: 400 });
  }
  let targetSid = null;
  for (const [sid, session] of sessions) {
    if (session.userId === user.id && sessionFingerprint(sid) === fingerprint) {
      targetSid = sid;
      break;
    }
  }
  if (!targetSid) {
    const result = await sql(user, "SELECT sid FROM kasa_sessions WHERE user_id=? AND expires_at>? LIMIT 200", [arg("text", user.id), arg("integer", Date.now())]);
    for (const row of result.rows || []) {
      const sid = cell(row[0]);
      if (sid && sessionFingerprint(sid) === fingerprint) {
        targetSid = sid;
        break;
      }
    }
  }
  if (!targetSid) return false;
  sessions.delete(targetSid);
  try {
    await sql(user, "DELETE FROM kasa_sessions WHERE user_id=? AND sid=?", [arg("text", user.id), arg("text", targetSid)]);
  } catch (err) {
    console.error(`[kasa-api] revokeSessionByFingerprint db-delete-failed user=${user.id} detail=${String(err?.logDetail || err?.message || "").slice(0, 120)}`);
  }
  return true;
}
async function fetchAuditEvents(user) {
  const events = [];
  try {
    for (const device of await listDevices(user)) {
      if (device.createdAt) events.push({ kind: "device_added", title: "Cihaz eklendi", detail: device.name, timestamp: device.createdAt });
      if (device.lastUsedAt) events.push({ kind: "device_used", title: "Son cihaz girişi", detail: device.name, timestamp: device.lastUsedAt });
    }
  } catch {}
  try {
    const rec = await sql(user, "SELECT recovered_at,device_count,note FROM kasa_account_recovery WHERE user_id=? ORDER BY recovered_at DESC LIMIT 20", [arg("text", user.id)]);
    for (const row of rec.rows || []) {
      events.push({ kind: "recovery", title: "Cihaz kurtarma / sıfırlama", detail: `${Number(cell(row[1]) || 0)} cihaz sıfırlandı`, timestamp: cell(row[0]) });
    }
  } catch {}
  try {
    const hist = await sql(user, "SELECT revision,created_at FROM kasa_vault_history WHERE user_id=? ORDER BY revision DESC LIMIT 20", [arg("text", user.id)]);
    for (const row of hist.rows || []) {
      events.push({ kind: "vault_revision", title: "Kasa sürüm yedeği", detail: `Revizyon ${Number(cell(row[0]))}`, timestamp: cell(row[1]) });
    }
  } catch {}
  return events
    .filter(e => e.timestamp)
    .sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)))
    .slice(0, 50);
}
function hashPairingCode(value) { return crypto.createHash("sha256").update(String(value)).digest("hex"); }
async function createPairing(user, data) {
  const now = Date.now();
  await sql(user, "DELETE FROM kasa_device_pairings WHERE expires_at < ?", [arg("integer", now - 24 * 60 * 60 * 1000)]);
  const count = await sql(user, "SELECT COUNT(*) FROM kasa_device_pairings WHERE user_id=? AND expires_at>? AND approved_at IS NULL", [arg("text", user.id), arg("integer", now)]);
  if (Number(cell(count.rows?.[0]?.[0]) || 0) >= 20) throw Object.assign(new Error("Çok fazla bekleyen cihaz isteği var."), { status: 429 });
  const requestId = crypto.randomBytes(24).toString("base64url"), code = crypto.randomBytes(8).toString("base64url");
  await sql(user, "INSERT INTO kasa_device_pairings(request_id,user_id,device_id,public_key,device_name,code_hash,expires_at,approved_at) VALUES(?,?,?,?,?,?,?,NULL)", [arg("text", requestId), arg("text", user.id), arg("text", data.deviceId), arg("text", JSON.stringify(data.publicKey)), arg("text", data.deviceName.trim()), arg("text", hashPairingCode(code)), arg("integer", now + 10 * 60 * 1000)]);
  return { requestId, code, expiresAt: now + 10 * 60 * 1000 };
}
async function fetchPairingByCode(user, code) {
  const result = await sql(user, "SELECT request_id,device_id,public_key,device_name,expires_at FROM kasa_device_pairings WHERE user_id=? AND code_hash=? AND expires_at>? AND approved_at IS NULL", [arg("text", user.id), arg("text", hashPairingCode(code)), arg("integer", Date.now())]);
  const row = result.rows?.[0];
  return row ? { requestId: cell(row[0]), deviceId: cell(row[1]), publicKey: JSON.parse(cell(row[2])), deviceName: cell(row[3]), expiresAt: Number(cell(row[4])) } : null;
}
async function markPairingApproved(user, requestId) {
  await sql(user, "UPDATE kasa_device_pairings SET approved_at=?,code_hash=NULL WHERE request_id=? AND user_id=? AND approved_at IS NULL", [arg("integer", Date.now()), arg("text", requestId), arg("text", user.id)]);
}
async function pairingApproved(user, requestId) {
  const result = await sql(user, "SELECT p.expires_at,d.device_id FROM kasa_device_pairings p LEFT JOIN kasa_devices d ON d.user_id=p.user_id AND d.device_id=p.device_id WHERE p.user_id=? AND p.request_id=?", [arg("text", user.id), arg("text", requestId)]);
  const row = result.rows?.[0];
  if (!row || Number(cell(row[0])) < Date.now()) return null;
  return { approved: cell(row[1]) !== null, expiresAt: Number(cell(row[0])) };
}
async function revokeDevice(user, deviceId) {
  const result = await sql(user, "DELETE FROM kasa_devices WHERE user_id=? AND device_id=?", [arg("text", user.id), arg("text", deviceId)]);
  await sql(user, "DELETE FROM kasa_device_pairings WHERE user_id=? AND device_id=?", [arg("text", user.id), arg("text", deviceId)]);
  return Number(result.affected_row_count) === 1;
}
const MIN_VAULT_ITERATIONS = 310000;
const MAX_VAULT_ITERATIONS = 2000000;
function validateVaultPayload(data) {
  if (!data || typeof data.salt !== "string" || typeof data.payload !== "string" || !Number.isSafeInteger(data.expectedRevision) || data.expectedRevision < 0 || data.payload.length > 1500000) throw Object.assign(new Error("Geçersiz kasa verisi."), { status: 400 });
  const envelope = Buffer.from(data.payload, "base64");
  if (!envelope.length || envelope.toString("base64") !== data.payload) throw Object.assign(new Error("Kasa yükü base64 biçiminde değil."), { status: 400 });
  const saltBytes = Buffer.from(data.salt, "base64");
  if (saltBytes.length !== 16 || saltBytes.toString("base64") !== data.salt) throw Object.assign(new Error("Kasa tuzu geçersiz."), { status: 400 });
  let box;
  try { box = JSON.parse(envelope.toString("utf8")); } catch { throw Object.assign(new Error("Şifreli kasa zarfı okunamadı."), { status: 400 }); }
  if (!box || (box.Version !== 1 && box.Version !== 2 && box.Version !== 3)) throw Object.assign(new Error("Kasa biçimi veya KDF ayarı desteklenmiyor."), { status: 400 });
  if (box.Version === 1 && box.KdfIterations !== undefined && box.KdfIterations !== 0) throw Object.assign(new Error("Kasa biçimi veya KDF ayarı desteklenmiyor."), { status: 400 });
  if ((box.Version === 2 || box.Version === 3) && (!Number.isInteger(box.KdfIterations) || box.KdfIterations < MIN_VAULT_ITERATIONS || box.KdfIterations > MAX_VAULT_ITERATIONS)) throw Object.assign(new Error("Kasa biçimi veya KDF ayarı desteklenmiyor."), { status: 400 });
  if (box.Version === 3) {
    if (box.Cipher !== "AES-256-GCM" || box.Kdf !== "PBKDF2-SHA256" || typeof box.HasSecretKey !== "boolean") throw Object.assign(new Error("Kasa biçimi veya KDF ayarı desteklenmiyor."), { status: 400 });
    try {
      const iv = Buffer.from(box.IV || "", "base64"), cipher = Buffer.from(box.Ciphertext || "", "base64");
      if (iv.length !== 12 || cipher.length < 16 || iv.toString("base64") !== box.IV || cipher.toString("base64") !== box.Ciphertext) throw new Error();
    } catch { throw Object.assign(new Error("Kasa zarfı eksik veya bozuk."), { status: 400 }); }
    return;
  }
  try {
    const iv = Buffer.from(box.IV || "", "base64"), cipher = Buffer.from(box.Ciphertext || "", "base64"), mac = Buffer.from(box.MAC || "", "base64");
    if (iv.length !== 16 || cipher.length < 16 || cipher.length % 16 !== 0 || mac.length !== 32 || iv.toString("base64") !== box.IV || cipher.toString("base64") !== box.Ciphertext || mac.toString("base64") !== box.MAC) throw new Error();
  } catch { throw Object.assign(new Error("Kasa zarfı eksik veya bozuk."), { status: 400 }); }
}
function parseEnvelopeMeta(payload) {
  try {
    const box = JSON.parse(Buffer.from(String(payload || ""), "base64").toString("utf8"));
    if (!box || (box.Version !== 1 && box.Version !== 2 && box.Version !== 3)) return null;
    const kdfIterations = box.Version === 1 ? 310000 : Number(box.KdfIterations);
    if (!Number.isInteger(kdfIterations)) return null;
    return { version: box.Version, kdfIterations, hasSecretKey: box.Version === 3 ? !!box.HasSecretKey : false };
  } catch { return null; }
}
function checkVaultTransition(currentPayload, nextPayload, options = {}) {
  const current = parseEnvelopeMeta(currentPayload);
  const next = parseEnvelopeMeta(nextPayload);
  if (!current || !next) return;
  if (next.version < current.version) {
    throw Object.assign(new Error("Güvenlik düşürme (downgrade) engellendi: daha eski kasa sürümü yazılamaz."), { status: 409 });
  }
  if (next.kdfIterations < current.kdfIterations) {
    throw Object.assign(new Error("Güvenlik düşürme (downgrade) engellendi: KDF iterasyon sayısı azaltılamaz."), { status: 409 });
  }
  if (current.hasSecretKey && !next.hasSecretKey && options.allowDisableSecretKey !== true) {
    throw Object.assign(new Error("Secret Key koruması yalnızca açık kapatma işlemiyle kaldırılabilir."), { status: 409 });
  }
}
async function latestAccountRecovery(user) {
  if (!user?.url || !user.token) return null;
  try {
    const result = await sql(user, "SELECT recovered_at FROM kasa_account_recovery WHERE user_id=? ORDER BY recovered_at DESC LIMIT 1", [arg("text", user.id)]);
    const row = result.rows?.[0];
    return row ? cell(row[0]) : null;
  } catch { return null; }
}
function computeSriHash(buf) {
  return "sha384-" + crypto.createHash("sha384").update(buf).digest("base64");
}
function injectSriIntoHtml(html, hashes) {
  let out = String(html);
  if (hashes?.styles) {
    out = out.replace(/(<link\s+rel="stylesheet"\s+href="\/styles\.css(?:\?[^"]*)?")(\s*>)/, `$1 integrity="${hashes.styles}" crossorigin="anonymous"$2`);
  }
  if (hashes?.app) {
    out = out.replace(/(<script\s+src="\/app\.js(?:\?[^"]*)?")([^>]*><\/script>)/, `$1 integrity="${hashes.app}" crossorigin="anonymous"$2`);
  }
  return out;
}
async function writeVault(user, data) {
  validateVaultPayload(data);
  let result;
  if (data.expectedRevision === 0) {
    result = await sql(user, "INSERT INTO kasa_vault(user_id,vault_salt,payload,revision) VALUES(?,?,?,1) ON CONFLICT(user_id) DO NOTHING", [arg("text", user.id), arg("text", data.salt), arg("text", data.payload)]);
  } else {
    const current = await fetchVault(user);
    if (!current || current.revision !== data.expectedRevision) return { conflict: true, current };
    checkVaultTransition(current.payload, data.payload, { allowDisableSecretKey: data?.allowDisableSecretKey === true });
    await saveVaultHistory(user, current, await getAccountPasswordHash(user));
    result = await sql(user, "UPDATE kasa_vault SET vault_salt=?,payload=?,revision=revision+1 WHERE user_id=? AND revision=?", [arg("text", data.salt), arg("text", data.payload), arg("text", user.id), arg("integer", data.expectedRevision)]);
  }
  if (Number(result.affected_row_count) !== 1) return { conflict: true, current: await fetchVault(user) };
  const verified = await fetchVault(user);
  if (!verified || verified.revision !== data.expectedRevision + 1 || verified.salt !== data.salt || verified.payload !== data.payload) throw Object.assign(new Error("Turso yazımı sonrası doğrulama başarısız oldu."), { status: 502 });
  return { conflict: false, current: verified };
}
async function rotateVaultPassword(user, data, passwordHash) {
  validateVaultPayload(data);
  if (data.expectedRevision < 1) throw Object.assign(new Error("Önce kasa bulutla eşitlenmeli."), { status: 409 });
  const current = await fetchVault(user);
  if (!current || current.revision !== data.expectedRevision) return { conflict: true, current };
  checkVaultTransition(current.payload, data.payload, { allowDisableSecretKey: false });
  await saveVaultHistory(user, current, await getAccountPasswordHash(user));
  const result = await sql(user, "UPDATE kasa_vault SET vault_salt=?,payload=?,revision=revision+1,password_hash=? WHERE user_id=? AND revision=?", [arg("text", data.salt), arg("text", data.payload), arg("text", passwordHash), arg("text", user.id), arg("integer", data.expectedRevision)]);
  if (Number(result.affected_row_count) !== 1) return { conflict: true, current: await fetchVault(user) };
  const verifiedRow = await sql(user, "SELECT vault_salt, payload, revision, password_hash FROM kasa_vault WHERE user_id = ?", [arg("text", user.id)]);
  const row = verifiedRow.rows?.[0];
  const verified = row ? { salt: cell(row[0]), payload: cell(row[1]), revision: Number(cell(row[2])), passwordHash: cell(row[3]) } : null;
  if (!verified || verified.revision !== data.expectedRevision + 1 || verified.salt !== data.salt || verified.payload !== data.payload || verified.passwordHash !== passwordHash) throw Object.assign(new Error("Parola değişikliği sonrası kasa doğrulanamadı."), { status: 502 });
  return { conflict: false, current: { salt: verified.salt, payload: verified.payload, revision: verified.revision } };
}
const sriCache = new Map();
async function getAssetSriHash(fileName) {
  const full = path.join(ROOT, "public", fileName);
  const stat = await fs.promises.stat(full);
  const cached = sriCache.get(fileName);
  if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) return cached.hash;
  const buf = await fs.promises.readFile(full);
  const hash = computeSriHash(buf);
  sriCache.set(fileName, { mtimeMs: stat.mtimeMs, size: stat.size, hash });
  return hash;
}
function staticFile(res, pathname) {
  const routes = {
    "/": "index.html",
    "/app.js": "app.js",
    "/styles.css": "styles.css",
    "/sw.js": "sw.js",
    "/manifest.webmanifest": "manifest.webmanifest",
    "/icons/icon-192.svg": "icons/icon-192.svg",
    "/icons/icon-512.svg": "icons/icon-512.svg"
  };
  const file = routes[pathname];
  if (!file) return false;
  const full = path.join(ROOT, "public", file);
  fs.readFile(full, async (err, data) => {
    if (err) { res.writeHead(404); return res.end(); }
    let body = data;
    if (file === "index.html") {
      try {
        const [app, styles] = await Promise.all([getAssetSriHash("app.js"), getAssetSriHash("styles.css")]);
        body = Buffer.from(injectSriIntoHtml(data.toString("utf8"), { app, styles }), "utf8");
      } catch {}
    }
    const type = file.endsWith(".js") ? "text/javascript; charset=utf-8" : file.endsWith(".css") ? "text/css; charset=utf-8" : file.endsWith(".svg") ? "image/svg+xml" : file.endsWith(".webmanifest") ? "application/manifest+json; charset=utf-8" : "text/html; charset=utf-8";
    const revalidate = ["index.html", "app.js", "styles.css", "sw.js"].includes(file);
    const headers = { "Content-Type": type, "Cache-Control": revalidate ? "no-cache" : "public, max-age=3600", ...securityHeaders() };
    res.writeHead(200, headers);
    res.end(body);
  });
  return true;
}
const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url || "/", "http://localhost"); }
  catch { return send(res, 400, { error: "Geçersiz istek adresi." }); }
  if (req.method === "GET" && staticFile(res, url.pathname)) return;
  if (url.pathname.startsWith("/api/") && req.method !== "GET" && !checkOrigin(req)) return send(res, 403, { error: "İstek kaynağı reddedildi." });
  try {
    if (req.method === "POST" && url.pathname === "/api/auth/params") {
      const body = await bodyJson(req, 4096), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      if (!allowRequestWindow(clientAddress(req) + ":auth-params", 40, 60 * 1000)) return send(res, 429, { error: "Çok fazla istek. Bir dakika sonra tekrar dene." });
      const account = Object.hasOwn(users, username) ? users[username] : null;
      const hash = account ? await getAccountPasswordHash(account) : "";
      const parsed = hash ? parsePasswordHash(hash) : null;
      if (parsed && parsed.mode === "v2") {
        return send(res, 200, { mode: "v2", authSalt: parsed.authSalt, iterations: parsed.clientIterations });
      }
      return send(res, 200, { mode: "legacy", authSalt: dummyAuthSalt(username), iterations: KDF_ITERATIONS });
    }
    if (req.method === "POST" && url.pathname === "/api/passkeys/login/options") {
      const body = await bodyJson(req, 4096), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      if (!allowRequestWindow(clientAddress(req) + ":passkey-opts", 30, 60 * 1000)) return send(res, 429, { error: "Çok fazla passkey isteği. Bir dakika sonra tekrar dene." });
      const account = Object.hasOwn(users, username) ? users[username] : null;
      const keys = account ? await listPasskeys(account) : [];
      if (!keys.length) return send(res, 200, { required: false });
      const challenge = issuePasskeyChallenge(username, "login");
      return send(res, 200, {
        required: true,
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        rpId: challenge.rpId,
        allowCredentials: keys.map(k => ({ id: k.id, type: "public-key", transports: k.transports }))
      });
    }
    if (req.method === "POST" && url.pathname === "/api/device/challenge") {
      const body = await bodyJson(req, 8192), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      const purpose = body.purpose;
      if (!Object.hasOwn(users, username) || !validDeviceId(body.deviceId) || !["bootstrap", "login"].includes(purpose)) return send(res, 400, { error: "Cihaz isteği geçersiz." });
      if (!allowRequestWindow(clientAddress(req) + ":device-challenge", 30, 60 * 1000)) return send(res, 429, { error: "Çok fazla cihaz doğrulama isteği. Bir dakika sonra tekrar dene." });
      return send(res, 200, issueDeviceChallenge(username, body.deviceId, purpose));
    }
    if (req.method === "POST" && url.pathname === "/api/device/bootstrap") {
      const body = await bodyJson(req, 16384), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      const user = Object.hasOwn(users, username) ? users[username] : null;
      const bucket = clientAddress(req) + ":device-bootstrap:" + username, now = Date.now();
      const failures = await loadEffectiveFailure(user, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla başarısız kurulum denemesi. Daha sonra tekrar dene." });
      const passwordHash = user ? await getAccountPasswordHash(user) : DUMMY_PASSWORD_HASH;
      const passwordOk = await verifyAuthCredential(body, passwordHash);
      if (!user || !passwordOk || !secretMatches(user.setupCode, body.setupCode)) {
        await recordActionFailure(user, bucket, failures, now);
        return send(res, 401, { error: "İlk cihaz kurulumu doğrulanamadı." });
      }
      if (!validDeviceId(body.deviceId) || !validDeviceName(body.deviceName) || !importDevicePublicKey(body.publicKey) || !consumeDeviceChallenge(body.challengeId, username, body.deviceId, "bootstrap", body.signature, body.publicKey)) {
        await recordActionFailure(user, bucket, failures, now);
        return send(res, 401, { error: "İlk cihaz kurulumu doğrulanamadı." });
      }
      await clearActionFailure(user, bucket);
      if (await deviceCount(user) !== 0) return send(res, 409, { error: "Bu hesapta cihaz kayıtlı; yeni cihazı eşleştirme koduyla onayla." });
      if (!await saveDevice(user, body.deviceId, body.publicKey, body.deviceName, true)) return send(res, 409, { error: "Cihaz kaydedilemedi." });
      return send(res, 200, { registered: true });
    }
    if (req.method === "POST" && url.pathname === "/api/device/pair") {
      const body = await bodyJson(req, 16384), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      const user = Object.hasOwn(users, username) ? users[username] : null;
      if (!user || !validDeviceId(body.deviceId) || !validDeviceName(body.deviceName) || !importDevicePublicKey(body.publicKey)) return send(res, 400, { error: "Cihaz isteği geçersiz." });
      if (!allowPairRequest(clientAddress(req) + ":" + user.id, Date.now())) return send(res, 429, { error: "Bu ağdan çok fazla eşleştirme isteği yapıldı. Daha sonra tekrar dene." });
      if (await fetchDevice(user, body.deviceId)) return send(res, 409, { error: "Bu tarayıcı zaten kayıtlı; giriş sayfasını yenile." });
      return send(res, 200, await createPairing(user, body));
    }
    if (req.method === "POST" && url.pathname === "/api/device/pairing-status") {
      const body = await bodyJson(req, 4096), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      const user = Object.hasOwn(users, username) ? users[username] : null;
      if (!user || typeof body.requestId !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(body.requestId)) return send(res, 400, { error: "Eşleştirme isteği geçersiz." });
      if (!allowRequestWindow(clientAddress(req) + ":pairing-status:" + user.id, 30, 60 * 1000)) return send(res, 429, { error: "Çok sık eşleştirme durumu sorgulanıyor. Biraz sonra tekrar dene." });
      const state = await pairingApproved(user, body.requestId);
      return send(res, 200, { approved: !!state?.approved, expired: !state });
    }
    if (req.method === "POST" && url.pathname === "/api/login") {
      const body = await bodyJson(req, 16384);
      const submittedUsername = typeof body.username === "string" ? body.username : "";
      const username = submittedUsername.length <= 64 ? submittedUsername.toLocaleLowerCase("tr-TR").trim() : "";
      const user = Object.hasOwn(users, username) ? users[username] : null;
      const ip = clientAddress(req);
      const bucket = ip + ":" + username;
      const now = Date.now();
      pruneLoginFailures(now);
      const record = loginFailures.get(bucket) || { count: 0, until: 0 };
      const persistentRecord = user ? await loadPersistentFailure(user, bucket) : null;
      if (persistentRecord && persistentRecord.lastAttempt > (record.lastAttempt || 0)) loginFailures.set(bucket, persistentRecord);
      const effectiveRecord = loginFailures.get(bucket) || record;
      if (effectiveRecord.until > now) return send(res, 429, { error: "Çok fazla başarısız giriş. Birkaç dakika sonra tekrar dene." });
      const passwordHash = user ? await getAccountPasswordHash(user) : DUMMY_PASSWORD_HASH;
      const passwordOk = await verifyAuthCredential(body, passwordHash);
      if (!user || !passwordOk) {
        effectiveRecord.count += 1; effectiveRecord.lastAttempt = now; if (effectiveRecord.count >= 6) { effectiveRecord.count = 0; effectiveRecord.until = now + 5 * 60 * 1000; }
        loginFailures.set(bucket, effectiveRecord);
        if (user) await savePersistentFailure(user, bucket, effectiveRecord);
        return send(res, 401, { error: "Kullanıcı adı veya parola hatalı." });
      }
      if (!validDeviceId(body.deviceId)) return send(res, 401, { error: "Kullanıcı adı, parola veya onaylı cihaz doğrulanamadı." });
      const device = await fetchDevice(user, body.deviceId);
      if (!device || !consumeDeviceChallenge(body.challengeId, username, body.deviceId, "login", body.signature, device.publicKey)) {
        effectiveRecord.count += 1; effectiveRecord.lastAttempt = now; if (effectiveRecord.count >= 6) { effectiveRecord.count = 0; effectiveRecord.until = now + 5 * 60 * 1000; }
        loginFailures.set(bucket, effectiveRecord);
        await savePersistentFailure(user, bucket, effectiveRecord);
        return send(res, 401, { error: "Kullanıcı adı, parola veya onaylı cihaz doğrulanamadı." });
      }
      const userPasskeys = await listPasskeys(user);
      if (userPasskeys.length > 0) {
        const pk = body.passkey;
        const pkChallenge = pk && consumePasskeyChallenge(pk.challengeId, username, "login");
        const matched = pk && userPasskeys.find(item => item.id === pk.credentialId);
        let pkOk = false;
        if (pkChallenge && matched) {
          try {
            const verified = verifyWebAuthnAssertion(pk, { publicKeySpki: matched.publicKeySpki, storedSignCount: matched.signCount, expectedChallenge: pkChallenge, expectedOrigin: PUBLIC_ORIGIN, expectedRpId: RP_ID });
            await sql(user, "UPDATE kasa_passkeys SET sign_count=?,last_used_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?", [arg("integer", verified.signCount), arg("text", matched.id), arg("text", user.id)]);
            pkOk = true;
          } catch {}
        }
        if (!pkOk) {
          effectiveRecord.count += 1; effectiveRecord.lastAttempt = now; if (effectiveRecord.count >= 6) { effectiveRecord.count = 0; effectiveRecord.until = now + 5 * 60 * 1000; }
          loginFailures.set(bucket, effectiveRecord);
          await savePersistentFailure(user, bucket, effectiveRecord);
          return send(res, 401, { error: "Passkey / güvenlik anahtarı doğrulaması başarısız." });
        }
      }
      await sql(user, "UPDATE kasa_devices SET last_used_at=CURRENT_TIMESTAMP WHERE user_id=? AND device_id=?", [arg("text", user.id), arg("text", body.deviceId)]);
      loginFailures.delete(bucket);
      await deletePersistentFailure(user, bucket);
      if (!SESSION_SECRET || SESSION_SECRET.length < 32) return send(res, 503, { error: "Sunucu oturum anahtarı yapılandırılmamış." });
      for (const [sid, session] of sessions) if (session.expires < now || session.createdAt + ABSOLUTE_SESSION_MS < now) sessions.delete(sid);
      const userSessions = [...sessions.entries()].filter(([, session]) => session.username === username);
      while (userSessions.length >= MAX_SESSIONS_PER_USER) { const [sid] = userSessions.shift(); sessions.delete(sid); }
      while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
      const sid = crypto.randomBytes(32).toString("base64url");
      const absoluteExpires = now + ABSOLUTE_SESSION_MS;
      const session = { username, userId: user.id, deviceId: body.deviceId, createdAt: now, expires: now + SESSION_MS, absoluteExpires };
      sessions.set(sid, session);
      try { await sql(user, "INSERT INTO kasa_sessions(sid,user_id,username,device_id,created_at,expires_at,absolute_expires_at) VALUES(?,?,?,?,?,?,?)", [arg("text", sid), arg("text", user.id), arg("text", username), arg("text", body.deviceId), arg("integer", now), arg("integer", session.expires), arg("integer", absoluteExpires)]); } catch {}
      const signature = crypto.createHmac("sha256", SESSION_SECRET).update(sid).digest("base64url");
      const lastRecoveryAt = await latestAccountRecovery(user);
      return send(res, 200, { username, userId: user.id, idleMinutes: SESSION_IDLE_MINUTES, maxMinutes: SESSION_MAX_MINUTES, authTag: authHashTag(passwordHash), lastRecoveryAt }, { "Set-Cookie": `${sessionCookieName()}=${encodeURIComponent(sid + "." + signature)}; ${cookieFlags()}` });
    }
    if (req.method === "POST" && url.pathname === "/api/logout") {
      const auth = await authorized(req, { touch: false });
      if (auth) {
        sessions.forEach((v, k) => { if (v === auth) sessions.delete(k); });
        try { await sql(users[auth.username], "DELETE FROM kasa_sessions WHERE sid=?", [arg("text", cookie(req, sessionCookieName()).split(".")[0])]); } catch {}
      }
      return send(res, 200, { ok: true }, { "Set-Cookie": `${sessionCookieName()}=; ${cookieFlags(0)}` });
    }
    if (req.method === "POST" && url.pathname === "/api/session/ping") {
      const body = await bodyJson(req, 1024).catch(() => ({}));
      const isActive = body?.active === true;
      const pingAuth = await authorized(req, { touch: isActive });
      if (!pingAuth) return send(res, 401, { error: "Oturum açılmalı." }, { "Set-Cookie": `${sessionCookieName()}=; ${cookieFlags(0)}` });
      const extraHeaders = {};
      if (isActive) {
        const packedCookie = cookie(req, sessionCookieName());
        if (packedCookie) {
          const remainingMs = Math.min(SESSION_MS, (pingAuth.absoluteExpires ?? pingAuth.createdAt + ABSOLUTE_SESSION_MS) - Date.now());
          extraHeaders["Set-Cookie"] = `${sessionCookieName()}=${encodeURIComponent(packedCookie)}; ${cookieFlags(remainingMs)}`;
        }
      }
      return send(res, 200, { ok: true, idleMinutes: SESSION_IDLE_MINUTES, maxMinutes: SESSION_MAX_MINUTES, expiresAt: pingAuth.expires }, extraHeaders);
    }
    const auth = await authorized(req);
    if (req.method === "POST" && url.pathname === "/api/password/change") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req), account = users[auth.username];
      const useV2 = typeof body.newAuthSalt === "string" && typeof body.newAuthKey === "string";
      const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
      const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
      if (!useV2 && (newPassword.length < 12 || newPassword.length > 1024 || newPassword === currentPassword)) return send(res, 400, { error: "Yeni parola en az 12 karakter olmalı ve mevcut paroladan farklı olmalı." });
      const bucket = clientAddress(req) + ":password-change:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla başarısız parola değişikliği denemesi. Birkaç dakika sonra tekrar dene." });
      const currentHash = await getAccountPasswordHash(account);
      const parsedCurrent = parsePasswordHash(currentHash);
      if (parsedCurrent?.mode === "v2" && !useV2) {
        return send(res, 409, { error: "Güvenlik düşürme (downgrade) engellendi: Auth v2 hesabında eski parola biçimine dönülemez." });
      }
      const currentOk = await verifyAuthCredential({ password: currentPassword, authKey: body.currentAuthKey ?? body.authKey }, currentHash);
      if (!currentOk) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Mevcut parola doğrulanamadı." });
      }
      if (useV2 && await verifyAuthKeyV2(body.newAuthKey, currentHash)) {
        return send(res, 400, { error: "Yeni parola mevcut paroladan farklı olmalı." });
      }
      const nextHash = useV2 ? await createAuthV2Hash(body.newAuthSalt, body.newAuthKey, resolveClientIterations(body.clientIterations, currentHash)) : await createPasswordHash(newPassword);
      const result = await rotateVaultPassword(account, body, nextHash);
      if (result.conflict) return send(res, 409, { error: "Kasa bu sırada başka bir cihazda değiştirildi; yeniden eşitleyip tekrar dene.", revision: result.current?.revision ?? null });
      await clearActionFailure(account, bucket);
      for (const [sid, session] of sessions) if (session.username === auth.username && session !== auth) sessions.delete(sid);
      let sessionsRevoked = true;
      try {
        await sql(account, "DELETE FROM kasa_sessions WHERE username=? AND sid<>?", [arg("text", auth.username), arg("text", cookie(req, sessionCookieName()).split(".")[0])]);
      } catch (err) {
        sessionsRevoked = false;
        console.error(`[kasa-api] POST /api/password/change session-cleanup-failed user=${auth.username} detail=${String(err?.logDetail || err?.message || "").slice(0, 120)}`);
      }
      return send(res, 200, { revision: result.current.revision, authMode: useV2 ? "v2" : "legacy", authTag: authHashTag(nextHash), sessionsRevoked });
    }
    if (req.method === "POST" && url.pathname === "/api/password/upgrade-auth") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 8192), account = users[auth.username];
      const bucket = clientAddress(req) + ":upgrade-auth:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla deneme. Birkaç dakika sonra tekrar dene." });
      const hashState = await getStoredPasswordHashState(account);
      if (hashState.missingVault) return send(res, 409, { error: "Kasa kaydı bulunamadı." });
      const currentHash = hashState.effectiveHash;
      const currentOk = await verifyAuthCredential({ password: body.currentPassword ?? body.password, authKey: body.currentAuthKey ?? body.authKey }, currentHash);
      if (!currentOk) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Mevcut parola doğrulanamadı." });
      }
      const nextHash = await createAuthV2Hash(body.newAuthSalt, body.newAuthKey, resolveClientIterations(body.clientIterations, currentHash));
      const upgraded = await upgradeAuthHashSafely(account, hashState.storedHash, nextHash);
      if (upgraded.conflict) return send(res, 409, { error: "Parola bu sırada başka bir cihazda değiştirildi; yenileyip tekrar dene." });
      let historyUpdated = true;
      try {
        await sql(account, "UPDATE kasa_vault_history SET password_hash=? WHERE user_id=? AND password_hash=?", [arg("text", nextHash), arg("text", account.id), arg("text", currentHash)]);
      } catch (err) {
        historyUpdated = false;
        console.error(`[kasa-api] POST /api/password/upgrade-auth history-retag-failed user=${auth.username} detail=${String(err?.logDetail || err?.message || "").slice(0, 120)}`);
      }
      await clearActionFailure(account, bucket);
      return send(res, 200, { upgraded: true, authMode: "v2", authTag: authHashTag(nextHash), historyUpdated });
    }
    if (req.method === "POST" && url.pathname === "/api/watchtower/pwned-range") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      if (!allowRequestWindow(auth.username + ":hibp", 60, 60 * 1000)) return send(res, 429, { error: "Çok fazla sızıntı kontrolü isteği. Bir dakika sonra tekrar dene." });
      const body = await bodyJson(req, 1024);
      const result = await fetchHibpRange(body?.prefix);
      return send(res, 200, result);
    }
    if (req.method === "GET" && url.pathname === "/api/passkeys") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const keys = await listPasskeys(users[auth.username]);
      return send(res, 200, { passkeys: keys.map(k => ({ id: k.id, name: k.name, createdAt: k.createdAt, lastUsedAt: k.lastUsedAt })) });
    }
    if (req.method === "POST" && url.pathname === "/api/passkeys/register/options") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const challenge = issuePasskeyChallenge(auth.username, "register");
      const existing = await listPasskeys(users[auth.username]);
      return send(res, 200, {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        rp: { name: "Kasa Web", id: challenge.rpId },
        user: { id: Buffer.from(auth.userId, "utf8").toString("base64url"), name: auth.username, displayName: auth.username },
        excludeCredentials: existing.map(k => ({ id: k.id, type: "public-key", transports: k.transports }))
      });
    }
    if (req.method === "POST" && url.pathname === "/api/passkeys/register/verify") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 16384), account = users[auth.username];
      const bucket = clientAddress(req) + ":passkey-register:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla hatalı deneme. Birkaç dakika sonra tekrar dene." });
      const currentHash = await getAccountPasswordHash(account);
      if (!await verifyAuthCredential(body, currentHash)) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Parola doğrulanamadı." });
      }
      await clearActionFailure(account, bucket);
      const expectedChallenge = consumePasskeyChallenge(body.challengeId, auth.username, "register");
      if (!expectedChallenge) return send(res, 400, { error: "Passkey doğrulama süresi doldu; tekrar dene." });
      const id = typeof body.credentialId === "string" && /^[A-Za-z0-9_-]{16,512}$/.test(body.credentialId) ? body.credentialId : "";
      const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 64) : "Passkey";
      if (!id) return send(res, 400, { error: "Passkey kimliği geçersiz." });
      let verified;
      try { verified = verifyWebAuthnRegistration(body, { expectedChallenge, expectedOrigin: PUBLIC_ORIGIN, expectedRpId: RP_ID }); }
      catch (err) { return send(res, 400, { error: err.message }); }
      const existing = await listPasskeys(account);
      if (existing.length >= MAX_PASSKEYS_PER_USER) return send(res, 409, { error: `En fazla ${MAX_PASSKEYS_PER_USER} passkey eklenebilir.` });
      const transports = Array.isArray(body.transports) ? JSON.stringify(body.transports.filter(t => typeof t === "string").slice(0, 6)) : "[]";
      try {
        await sql(account, "INSERT INTO kasa_passkeys(id,user_id,username,name,public_key_spki,sign_count,transports) VALUES(?,?,?,?,?,?,?)", [arg("text", id), arg("text", account.id), arg("text", auth.username), arg("text", name), arg("text", verified.publicKeySpki), arg("integer", verified.signCount), arg("text", transports)]);
      } catch (err) {
        const detail = String(err?.logDetail || "");
        if (/no such table:\s*kasa_passkeys/i.test(detail)) return send(res, 503, { error: "Passkey tablosu bulunamadı. Önce passkey-migration.sql dosyasını çalıştır." });
        if (/UNIQUE constraint/i.test(detail)) return send(res, 409, { error: "Bu passkey zaten kayıtlı." });
        throw err;
      }
      return send(res, 200, { registered: true, id, name });
    }
    if (req.method === "POST" && url.pathname === "/api/passkeys/delete") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 4096), account = users[auth.username];
      const bucket = clientAddress(req) + ":passkey-delete:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla hatalı deneme. Birkaç dakika sonra tekrar dene." });
      const currentHash = await getAccountPasswordHash(account);
      if (!await verifyAuthCredential(body, currentHash)) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Parola doğrulanamadı." });
      }
      await clearActionFailure(account, bucket);
      if (typeof body.id !== "string" || !/^[A-Za-z0-9_-]{16,512}$/.test(body.id)) return send(res, 400, { error: "Geçersiz passkey kimliği." });
      const result = await sql(account, "DELETE FROM kasa_passkeys WHERE id=? AND user_id=?", [arg("text", body.id), arg("text", account.id)]);
      if (Number(result.affected_row_count) !== 1) return send(res, 404, { error: "Passkey bulunamadı." });
      return send(res, 200, { deleted: true });
    }
    if (req.method === "POST" && url.pathname === "/api/account/recover") {
      const body = await bodyJson(req, 8192), submitted = typeof body.username === "string" ? body.username : "";
      const username = submitted.length <= 64 ? submitted.toLocaleLowerCase("tr-TR").trim() : "";
      const account = Object.hasOwn(users, username) ? users[username] : null;
      const bucket = clientAddress(req) + ":account-recovery:" + username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla kurtarma denemesi. Birkaç dakika sonra tekrar dene." });
      const hash = account ? await getAccountPasswordHash(account) : DUMMY_PASSWORD_HASH;
      if (!account || !await verifyAuthCredential(body, hash) || !secretMatches(account.setupCode, body.setupCode)) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Kurtarma bilgileri doğrulanamadı." });
      }
      const count = await deviceCount(account);
      await sql(account, "DELETE FROM kasa_devices WHERE user_id=?", [arg("text", account.id)]);
      await sql(account, "DELETE FROM kasa_device_pairings WHERE user_id=?", [arg("text", account.id)]);
      await sql(account, "DELETE FROM kasa_sessions WHERE user_id=?", [arg("text", account.id)]);
      try {
        await sql(account, "DELETE FROM kasa_passkeys WHERE user_id=?", [arg("text", account.id)]);
      } catch (err) {
        if (!/no such table:\s*kasa_passkeys/i.test(String(err?.logDetail || ""))) throw err;
      }
      await sql(account, "INSERT INTO kasa_account_recovery(id,user_id,device_count,note) VALUES(?,?,?,?)", [arg("text", crypto.randomBytes(24).toString("base64url")), arg("text", account.id), arg("integer", count), arg("text", "Setup code account recovery completed")]);
      for (const [sid, session] of sessions) if (session.username === username) sessions.delete(sid);
      await clearActionFailure(account, bucket);
      return send(res, 200, { recovered: true });
    }
    if (req.method === "GET" && url.pathname === "/api/devices") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      return send(res, 200, { currentDeviceId: auth.deviceId, devices: await listDevices(users[auth.username]) });
    }
    if (req.method === "GET" && url.pathname === "/api/sessions") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const currentSid = cookie(req, sessionCookieName()).split(".")[0];
      return send(res, 200, { sessions: await listActiveSessions(users[auth.username], currentSid) });
    }
    if (req.method === "POST" && url.pathname === "/api/sessions/revoke") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 4096);
      const currentSid = cookie(req, sessionCookieName()).split(".")[0];
      if (!await revokeSessionByFingerprint(users[auth.username], currentSid, body.sessionId)) return send(res, 404, { error: "Oturum bulunamadı." });
      return send(res, 200, { revoked: true });
    }
    if (req.method === "GET" && url.pathname === "/api/audit") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      return send(res, 200, { events: await fetchAuditEvents(users[auth.username]) });
    }
    if (req.method === "POST" && url.pathname === "/api/device/approve") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 8192), account = users[auth.username];
      const bucket = clientAddress(req) + ":device-approve:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla başarısız cihaz onayı. Birkaç dakika sonra tekrar dene." });
      const passwordOk = await verifyAuthCredential(body, await getAccountPasswordHash(account));
      const code = typeof body.code === "string" ? body.code.trim() : "";
      if (!passwordOk) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Parola doğrulanamadı." });
      }
      if (!/^[A-Za-z0-9_-]{11}$/.test(code)) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 400, { error: "Eşleştirme kodu geçersiz veya süresi dolmuş." });
      }
      const pairing = await fetchPairingByCode(account, code);
      if (!pairing) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 400, { error: "Eşleştirme kodu geçersiz veya süresi dolmuş." });
      }
      await clearActionFailure(account, bucket);
      if (await deviceCount(account) >= MAX_DEVICES_PER_USER) return send(res, 409, { error: `En fazla ${MAX_DEVICES_PER_USER} onaylı cihaz eklenebilir.` });
      if (!await saveDevice(account, pairing.deviceId, pairing.publicKey, pairing.deviceName)) return send(res, 409, { error: "Cihaz zaten kayıtlı veya eklenemedi." });
      await markPairingApproved(account, pairing.requestId);
      return send(res, 200, { approved: true, deviceName: pairing.deviceName });
    }
    if (req.method === "POST" && url.pathname === "/api/device/revoke") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req, 8192), account = users[auth.username];
      const bucket = clientAddress(req) + ":device-revoke:" + auth.username, now = Date.now();
      const failures = await loadEffectiveFailure(account, bucket, now);
      if (failures.until > now) return send(res, 429, { error: "Çok fazla başarısız cihaz işlemi. Birkaç dakika sonra tekrar dene." });
      if (!await verifyAuthCredential(body, await getAccountPasswordHash(account))) {
        await recordActionFailure(account, bucket, failures, now);
        return send(res, 401, { error: "Parola doğrulanamadı." });
      }
      await clearActionFailure(account, bucket);
      if (!validDeviceId(body.deviceId) || body.deviceId === auth.deviceId) return send(res, 400, { error: "Bu cihaz buradan kaldırılamaz." });
      if (await deviceCount(account) < 2) return send(res, 409, { error: "Hesapta en az bir onaylı cihaz kalmalı." });
      if (!await revokeDevice(account, body.deviceId)) return send(res, 404, { error: "Cihaz bulunamadı." });
      for (const [sid, session] of sessions) if (session.username === auth.username && session.deviceId === body.deviceId) sessions.delete(sid);
      try {
        await sql(account, "DELETE FROM kasa_sessions WHERE user_id=? AND device_id=?", [arg("text", account.id), arg("text", body.deviceId)]);
      } catch (err) {
        console.error(`[kasa-api] POST /api/device/revoke session-cleanup-failed user=${auth.username} detail=${String(err?.logDetail || err?.message || "").slice(0, 120)}`);
      }
      return send(res, 200, { revoked: true });
    }
    if (req.method === "GET" && url.pathname === "/api/vault") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const remote = await fetchVault(users[auth.username]);
      return send(res, 200, { userId: auth.userId, vault: remote });
    }
    if (req.method === "GET" && url.pathname === "/api/vault/history") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      return send(res, 200, { history: await fetchVaultHistory(users[auth.username]) });
    }
    if (req.method === "POST" && url.pathname === "/api/vault/history/restore") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req), account = users[auth.username];
      const revision = Number(body.revision);
      if (!Number.isSafeInteger(revision) || revision < 1) return send(res, 400, { error: "Geçersiz sürüm." });
      const historic = await fetchHistorySnapshot(account, revision);
      if (!historic) return send(res, 404, { error: "Sürüm bulunamadı." });
      const currentHash = await getAccountPasswordHash(account);
      if (!canRestoreHistorySnapshot(historic, currentHash)) return send(res, 409, { error: "Bu sürüm eski ana parolayla şifrelenmiş. Önce eski parolayla kasa kurtarmaya gerek duyulur." });
      const current = await fetchVault(account);
      if (!current || current.revision !== body.expectedRevision) return send(res, 409, { error: "Kasa sürümü değişmiş; yenileyip tekrar dene." });
      checkVaultTransition(current.payload, historic.payload, { allowDisableSecretKey: body?.allowDisableSecretKey === true });
      await saveVaultHistory(account, current, currentHash);
      const result = await sql(account, "UPDATE kasa_vault SET vault_salt=?,payload=?,revision=revision+1 WHERE user_id=? AND revision=?", [arg("text", historic.salt), arg("text", historic.payload), arg("text", account.id), arg("integer", current.revision)]);
      if (Number(result.affected_row_count) !== 1) return send(res, 409, { error: "Sürüm geri alınamadı." });
      const restored = await fetchVault(account);
      if (!restored || restored.revision !== current.revision + 1 || restored.salt !== historic.salt || restored.payload !== historic.payload) return send(res, 502, { error: "Geri alınan sürüm doğrulanamadı." });
      return send(res, 200, { vault: restored });
    }
    if (req.method === "POST" && url.pathname === "/api/vault/history/snapshot") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req);
      const revision = Number(body.revision);
      if (!Number.isSafeInteger(revision) || revision < 1) return send(res, 400, { error: "Geçersiz sürüm." });
      const historic = await fetchHistorySnapshot(users[auth.username], revision);
      if (!historic) return send(res, 404, { error: "Sürüm bulunamadı." });
      const currentHash = await getAccountPasswordHash(users[auth.username]);
      if (!canRestoreHistorySnapshot(historic, currentHash)) return send(res, 409, { error: "Bu sürüm mevcut ana parola ile açılabilir değil." });
      return send(res, 200, { vault: { salt: historic.salt, payload: historic.payload, revision: historic.revision } });
    }
    if (req.method === "PUT" && url.pathname === "/api/vault") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const body = await bodyJson(req);
      const result = await writeVault(users[auth.username], body);
      return send(res, result.conflict ? 409 : 200, result);
    }
    if (req.method === "GET" && url.pathname === "/api/health") return send(res, 200, { ok: true });
    return send(res, 404, { error: "Bulunamadı." });
  } catch (error) {
    const status = Number(error?.status);
    const clientError = status >= 400 && status < 500;
    const unavailable = status === 503;
    if (!clientError) {
      const redact = value => String(value || "").replace(/(?:https?|libsql):\/\/\S+/gi, "[url]").replace(/Bearer\s+\S+/gi, "Bearer [redacted]").slice(0, 180);
      const detail = error?.logDetail ? ` detail=${redact(error.logDetail)}` : "";
      const code = error?.code ? ` code=${redact(error.code)}` : "";
      const name = error?.name ? ` name=${redact(error.name)}` : "";
      console.error(`[kasa-api] ${req.method} ${url.pathname} status=${Number.isFinite(status) ? status : 500}${name}${code} msg=${redact(error?.message)}${detail}`);
    }
    return send(res, clientError || unavailable ? status : 500, { error: clientError || unavailable ? error.message : "İstek tamamlanamadı." });
  }
});
server.headersTimeout = 15000;
server.requestTimeout = 30000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 100;

function validateRuntimeConfig() {
  if (process.env.NODE_ENV !== "production") return;
  if (!PUBLIC_ORIGIN.startsWith("https://")) throw new Error("Üretimde APP_ORIGIN HTTPS olmalı.");
  if (Buffer.byteLength(SESSION_SECRET, "utf8") < 32 || SESSION_SECRET.toLowerCase().includes("replace-with")) throw new Error("Üretim SESSION_SECRET en az 32 rastgele byte olmalı.");
  for (const username of ["alper", "qorvena", "yarımgötdodo"]) {
    const user = users[username];
    const configured = [user.hash, user.url, user.token, user.setupCode].some(Boolean);
    if (!configured) continue;
    if (!parsePasswordHash(user.hash)) throw new Error(`${username} hesabının parola hash biçimi geçersiz.`);
    if (user.url) tursoEndpoint(user.url);
    if ((user.setupCode || (user.url && user.token)) && Buffer.byteLength(user.setupCode, "utf8") < 32) throw new Error(`${username} hesabı için en az 32 byte ilk cihaz kurulum kodu gerekli.`);
  }
}

if (require.main === module) {
  validateRuntimeConfig();
  server.listen(PORT, HOST, () => console.log(`Kasa Web API listening on ${HOST}:${PORT}`));
}
module.exports = { server, verifyPassword, verifyAuthKeyV2, verifyAuthCredential, parsePasswordHash, createPasswordHash, createAuthV2Hash, fetchHibpRange, parseAuthenticatorData, verifyWebAuthnRegistration, verifyWebAuthnAssertion, issuePasskeyChallenge, consumePasskeyChallenge, listPasskeys, getAccountPasswordHash, getStoredPasswordHashState, resolveClientIterations, upgradeAuthHashSafely, canRestoreHistorySnapshot, fetchHistorySnapshot, rotateVaultPassword, writeVault, validateVaultPayload, parseEnvelopeMeta, checkVaultTransition, computeSriHash, injectSriIntoHtml, tursoEndpoint, checkOrigin, validateRuntimeConfig, securityHeaders, cookieFlags, secretMatches, issueDeviceChallenge, consumeDeviceChallenge, sessionFingerprint, SESSION_IDLE_MINUTES, SESSION_MAX_MINUTES, SESSION_MS, ABSOLUTE_SESSION_MS };
