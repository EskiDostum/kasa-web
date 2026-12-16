"use strict";

// Kasa Web API. Run behind an HTTPS reverse proxy in production.
// All passwords and Turso credentials are supplied through environment variables.
const http = require("node:http");
const https = require("node:https");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { URL } = require("node:url");

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || (process.env.NODE_ENV === "production" ? "0.0.0.0" : "127.0.0.1");
const PUBLIC_ORIGIN = process.env.APP_ORIGIN || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`;
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const SESSION_MS = 8 * 60 * 60 * 1000;
const KDF_ITERATIONS = 600000;
const sessions = new Map();
const loginFailures = new Map();
const users = {
  alper: { id: "default", hash: process.env.ALPER_PASSWORD_HASH || "", url: process.env.ALPER_TURSO_URL || "", token: process.env.ALPER_TURSO_TOKEN || "" },
  "yarımgötdodo": { id: "user-yarim", hash: process.env.DODO_PASSWORD_HASH || "", url: process.env.DODO_TURSO_URL || "", token: process.env.DODO_TURSO_TOKEN || "" },
  qorvena: { id: "user-qorvena", hash: process.env.QORVENA_PASSWORD_HASH || "", url: process.env.QORVENA_TURSO_URL || "", token: process.env.QORVENA_TURSO_TOKEN || "" }
};

function send(res, status, body, headers = {}) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": data.length, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", ...headers });
  res.end(data);
}
function cookie(req, name) { const part = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "=")); return part ? decodeURIComponent(part.slice(name.length + 1)) : ""; }
function cookieFlags() { return `Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_MS / 1000)}${PUBLIC_ORIGIN.startsWith("https://") ? "; Secure" : ""}`; }
function checkOrigin(req) { const origin = req.headers.origin; return !!origin && origin === PUBLIC_ORIGIN; }
function bodyJson(req, max = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0, chunks = [];
    req.on("data", chunk => { size += chunk.length; if (size > max) { reject(Object.assign(new Error("İstek boyutu sınırı aşıldı."), { status: 413 })); req.destroy(); } else chunks.push(chunk); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch { reject(Object.assign(new Error("Geçersiz JSON."), { status: 400 })); } });
    req.on("error", reject);
  });
}
function parsePasswordHash(value) {
  const fields = String(value).split("$");
  if (fields.length !== 4 || fields[0] !== "pbkdf2-sha256") return null;
  const iterations = Number(fields[1]);
  const salt = Buffer.from(fields[2], "base64");
  const digest = Buffer.from(fields[3], "base64");
  if (!Number.isInteger(iterations) || iterations < KDF_ITERATIONS || iterations > 1200000 || salt.length < 16 || digest.length !== 32) return null;
  return { iterations, salt, digest };
}
function verifyPassword(password, value) {
  const parsed = parsePasswordHash(value);
  if (!parsed || typeof password !== "string" || password.length > 1024) return Promise.resolve(false);
  return new Promise((resolve, reject) => crypto.pbkdf2(password, parsed.salt, parsed.iterations, 32, "sha256", (err, actual) => {
    if (err) return reject(err);
    resolve(crypto.timingSafeEqual(actual, parsed.digest));
  }));
}
const DUMMY_PASSWORD_HASH = "pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
function authorized(req) {
  const packed = cookie(req, "kasa_sid").split(".");
  if (packed.length !== 2) return null;
  const [sid, signature] = packed;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(sid).digest("base64url");
  if (signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
  const session = sessions.get(sid);
  if (!session || session.expires < Date.now()) { sessions.delete(sid); return null; }
  session.expires = Date.now() + SESSION_MS;
  return session;
}
function tursoEndpoint(value) {
  let text = String(value || "").trim();
  if (text.startsWith("libsql://")) text = "https://" + text.slice(9);
  const parsed = new URL(text);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) throw new Error("Turso URL HTTPS olmalı.");
  return parsed.origin + "/v2/pipeline";
}
function arg(type, value) { return { type, value: String(value) }; }
async function sql(user, statement, args = []) {
  if (!user.url || !user.token) throw Object.assign(new Error("Bu hesap için Turso bağlantısı yapılandırılmamış."), { status: 503 });
  const response = await fetch(tursoEndpoint(user.url), {
    method: "POST", signal: AbortSignal.timeout(10000),
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + user.token },
    body: JSON.stringify({ baton: null, requests: [{ type: "execute", stmt: { sql: statement, args } }, { type: "close" }] })
  });
  if (!response.ok) throw Object.assign(new Error("Turso isteği başarısız oldu (HTTP " + response.status + ")."), { status: 502 });
  const root = await response.json();
  const first = root && Array.isArray(root.results) && root.results[0];
  if (!first || first.type !== "ok" || !first.response || !first.response.result) throw Object.assign(new Error("Turso SQL yanıtı doğrulanamadı."), { status: 502 });
  return first.response.result;
}
function cell(value) { return value && typeof value === "object" && "value" in value ? value.value : value; }
async function fetchVault(user) {
  const result = await sql(user, "SELECT vault_salt, payload, revision FROM kasa_vault WHERE user_id = ?", [arg("text", user.id)]);
  const rows = result.rows;
  if (!Array.isArray(rows) || !rows.length) return null;
  return { salt: cell(rows[0][0]), payload: cell(rows[0][1]), revision: Number(cell(rows[0][2])) };
}
async function writeVault(user, data) {
  if (!data || typeof data.salt !== "string" || typeof data.payload !== "string" || !Number.isSafeInteger(data.expectedRevision) || data.expectedRevision < 0 || data.payload.length > 1500000) throw Object.assign(new Error("Geçersiz kasa verisi."), { status: 400 });
  const envelope = Buffer.from(data.payload, "base64");
  if (!envelope.length || envelope.toString("base64") !== data.payload) throw Object.assign(new Error("Kasa yükü base64 biçiminde değil."), { status: 400 });
  const saltBytes = Buffer.from(data.salt, "base64");
  if (saltBytes.length !== 16 || saltBytes.toString("base64") !== data.salt) throw Object.assign(new Error("Kasa tuzu geçersiz."), { status: 400 });
  let box;
  try { box = JSON.parse(envelope.toString("utf8")); } catch { throw Object.assign(new Error("Şifreli kasa zarfı okunamadı."), { status: 400 }); }
  if (!box || (box.Version !== 1 && box.Version !== 2) || (box.Version === 2 && box.KdfIterations !== KDF_ITERATIONS) || (box.Version === 1 && box.KdfIterations !== undefined && box.KdfIterations !== 0)) throw Object.assign(new Error("Kasa biçimi veya KDF ayarı desteklenmiyor."), { status: 400 });
  try {
    const iv = Buffer.from(box.IV || "", "base64"), cipher = Buffer.from(box.Ciphertext || "", "base64"), mac = Buffer.from(box.MAC || "", "base64");
    if (iv.length !== 16 || cipher.length < 16 || cipher.length % 16 !== 0 || mac.length !== 32 || iv.toString("base64") !== box.IV || cipher.toString("base64") !== box.Ciphertext || mac.toString("base64") !== box.MAC) throw new Error();
  } catch { throw Object.assign(new Error("Kasa zarfı eksik veya bozuk."), { status: 400 }); }
  let result;
  if (data.expectedRevision === 0) {
    result = await sql(user, "INSERT INTO kasa_vault(user_id,vault_salt,payload,revision) VALUES(?,?,?,1) ON CONFLICT(user_id) DO NOTHING", [arg("text", user.id), arg("text", data.salt), arg("text", data.payload)]);
  } else {
    result = await sql(user, "UPDATE kasa_vault SET vault_salt=?,payload=?,revision=revision+1 WHERE user_id=? AND revision=?", [arg("text", data.salt), arg("text", data.payload), arg("text", user.id), arg("integer", data.expectedRevision)]);
  }
  if (Number(result.affected_row_count) !== 1) return { conflict: true, current: await fetchVault(user) };
  const verified = await fetchVault(user);
  if (!verified || verified.revision !== data.expectedRevision + 1 || verified.salt !== data.salt || verified.payload !== data.payload) throw Object.assign(new Error("Turso yazımı sonrası doğrulama başarısız oldu."), { status: 502 });
  return { conflict: false, current: verified };
}
function staticFile(res, pathname) {
  const routes = { "/": "index.html", "/app.js": "app.js", "/styles.css": "styles.css", "/sw.js": "sw.js", "/manifest.webmanifest": "manifest.webmanifest" };
  const file = routes[pathname];
  if (!file) return false;
  const full = path.join(ROOT, "public", file);
  fs.readFile(full, (err, data) => {
    if (err) { res.writeHead(404); return res.end(); }
    const type = file.endsWith(".js") ? "text/javascript; charset=utf-8" : file.endsWith(".css") ? "text/css; charset=utf-8" : file.endsWith(".webmanifest") ? "application/manifest+json; charset=utf-8" : "text/html; charset=utf-8";
    const headers = { "Content-Type": type, "Cache-Control": file === "index.html" ? "no-cache" : "public, max-age=3600", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" };
    if (PUBLIC_ORIGIN.startsWith("https://")) headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    res.writeHead(200, headers);
    res.end(data);
  });
  return true;
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (req.method === "GET" && staticFile(res, url.pathname)) return;
  if (url.pathname.startsWith("/api/") && req.method !== "GET" && !checkOrigin(req)) return send(res, 403, { error: "İstek kaynağı reddedildi." });
  try {
    if (req.method === "POST" && url.pathname === "/api/login") {
      const body = await bodyJson(req, 8192);
      const username = String(body.username || "").toLocaleLowerCase("tr-TR").trim();
      const user = users[username];
      const ip = req.socket.remoteAddress || "unknown";
      const bucket = ip + ":" + username;
      const record = loginFailures.get(bucket) || { count: 0, until: 0 };
      if (record.until > Date.now()) return send(res, 429, { error: "Çok fazla başarısız giriş. Birkaç dakika sonra tekrar dene." });
      const passwordOk = await verifyPassword(body.password, user ? user.hash : DUMMY_PASSWORD_HASH);
      if (!user || !passwordOk) {
        record.count += 1; if (record.count >= 6) { record.count = 0; record.until = Date.now() + 5 * 60 * 1000; }
        loginFailures.set(bucket, record);
        return send(res, 401, { error: "Kullanıcı adı veya parola hatalı." });
      }
      loginFailures.delete(bucket);
      if (!SESSION_SECRET || SESSION_SECRET.length < 32) return send(res, 503, { error: "Sunucu oturum anahtarı yapılandırılmamış." });
      const sid = crypto.randomBytes(32).toString("base64url");
      sessions.set(sid, { username, userId: user.id, expires: Date.now() + SESSION_MS });
      const signature = crypto.createHmac("sha256", SESSION_SECRET).update(sid).digest("base64url");
      return send(res, 200, { username, userId: user.id }, { "Set-Cookie": `kasa_sid=${encodeURIComponent(sid + "." + signature)}; ${cookieFlags()}` });
    }
    if (req.method === "POST" && url.pathname === "/api/logout") {
      const auth = authorized(req); if (auth) sessions.forEach((v, k) => { if (v === auth) sessions.delete(k); });
      return send(res, 200, { ok: true }, { "Set-Cookie": "kasa_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" });
    }
    const auth = authorized(req);
    if (req.method === "GET" && url.pathname === "/api/vault") {
      if (!auth) return send(res, 401, { error: "Oturum açılmalı." });
      const remote = await fetchVault(users[auth.username]);
      return send(res, 200, { vault: remote });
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
    return send(res, Number(error.status) || 502, { error: error.message || "İstek tamamlanamadı." });
  }
});

if (require.main === module) {
  if (process.env.NODE_ENV === "production" && !PUBLIC_ORIGIN.startsWith("https://")) throw new Error("Üretimde APP_ORIGIN HTTPS olmalı.");
  server.listen(PORT, HOST, () => console.log(`Kasa Web API listening on ${HOST}:${PORT}`));
}
module.exports = { server, verifyPassword, parsePasswordHash, writeVault };
