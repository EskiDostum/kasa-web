"use strict";

const crypto = require("node:crypto");

const MIN_LEGACY_KDF_ITERATIONS = 600000;
const KDF_ITERATIONS = 650000;

function isExactBase64(value, byteLength) {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  const buf = Buffer.from(value, "base64");
  return buf.length === byteLength && buf.toString("base64") === value;
}

function resolvePepper(pepper) {
  return typeof pepper === "string" ? pepper : (process.env.AUTH_PEPPER || "");
}

function applyPepper(digestBuf, pepper = "") {
  const secret = resolvePepper(pepper);
  if (!secret) return digestBuf;
  return crypto.createHmac("sha256", secret).update(digestBuf).digest();
}

function parsePasswordHash(value) {
  const fields = String(value).split("$");
  if ((fields.length === 4 || (fields.length === 5 && fields[4] === "p1")) && fields[0] === "pbkdf2-sha256") {
    const iterations = Number(fields[1]);
    const salt = Buffer.from(fields[2], "base64");
    const digest = Buffer.from(fields[3], "base64");
    if (!Number.isInteger(iterations) || iterations < MIN_LEGACY_KDF_ITERATIONS || iterations > 1200000 || salt.length < 16 || digest.length !== 32 || salt.toString("base64") !== fields[2] || digest.toString("base64") !== fields[3]) return null;
    return { mode: "legacy", iterations, salt, digest, peppered: fields.length === 5 };
  }
  if ((fields.length === 7 || (fields.length === 8 && fields[7] === "p1")) && fields[0] === "authv2" && fields[3] === "pbkdf2-sha256") {
    const authSalt = fields[1];
    const clientIterations = Number(fields[2]);
    const serverIterations = Number(fields[4]);
    const salt = Buffer.from(fields[5], "base64");
    const digest = Buffer.from(fields[6], "base64");
    if (!isExactBase64(authSalt, 16) || !Number.isInteger(clientIterations) || clientIterations < 310000 || clientIterations > 2000000 || !Number.isInteger(serverIterations) || serverIterations < 100000 || serverIterations > 1200000 || salt.length < 16 || digest.length !== 32 || salt.toString("base64") !== fields[5] || digest.toString("base64") !== fields[6]) return null;
    return { mode: "v2", authSalt, clientIterations, iterations: serverIterations, salt, digest, peppered: fields.length === 8 };
  }
  return null;
}

function verifyPassword(password, value, pepper) {
  const parsed = parsePasswordHash(value);
  if (!parsed || parsed.mode !== "legacy" || typeof password !== "string" || password.length > 1024) return Promise.resolve(false);
  const secret = resolvePepper(pepper);
  if (parsed.peppered && !secret) return Promise.resolve(false);
  return new Promise((resolve, reject) => crypto.pbkdf2(password, parsed.salt, parsed.iterations, 32, "sha256", (err, raw) => {
    if (err) return reject(err);
    const actual = parsed.peppered ? applyPepper(raw, secret) : raw;
    if (actual !== raw) raw.fill(0);
    const ok = actual.length === parsed.digest.length && crypto.timingSafeEqual(actual, parsed.digest);
    actual.fill(0);
    resolve(ok);
  }));
}

function verifyAuthKeyV2(authKeyB64, value, pepper) {
  const parsed = parsePasswordHash(value);
  if (!parsed || parsed.mode !== "v2" || !isExactBase64(authKeyB64, 32)) return Promise.resolve(false);
  const secret = resolvePepper(pepper);
  if (parsed.peppered && !secret) return Promise.resolve(false);
  const keyBytes = Buffer.from(authKeyB64, "base64");
  return new Promise((resolve, reject) => crypto.pbkdf2(keyBytes, parsed.salt, parsed.iterations, 32, "sha256", (err, raw) => {
    keyBytes.fill(0);
    if (err) return reject(err);
    const actual = parsed.peppered ? applyPepper(raw, secret) : raw;
    if (actual !== raw) raw.fill(0);
    const ok = actual.length === parsed.digest.length && crypto.timingSafeEqual(actual, parsed.digest);
    actual.fill(0);
    resolve(ok);
  }));
}

function verifyAuthCredential(body, storedHash, pepper) {
  const parsed = parsePasswordHash(storedHash);
  if (!parsed) return Promise.resolve(false);
  if (parsed.mode === "v2") return verifyAuthKeyV2(body?.authKey, storedHash, pepper);
  const password = typeof body === "string" ? body : (typeof body?.password === "string" ? body.password : "");
  return verifyPassword(password, storedHash, pepper);
}

function createPasswordHash(password, pepper) {
  const salt = crypto.randomBytes(16);
  const secret = resolvePepper(pepper);
  const suffix = secret ? "$p1" : "";
  return new Promise((resolve, reject) => crypto.pbkdf2(password, salt, KDF_ITERATIONS, 32, "sha256", (err, raw) => {
    if (err) return reject(err);
    const digest = secret ? applyPepper(raw, secret) : raw;
    const out = `pbkdf2-sha256$${KDF_ITERATIONS}$${salt.toString("base64")}$${digest.toString("base64")}${suffix}`;
    if (digest !== raw) raw.fill(0);
    digest.fill(0);
    resolve(out);
  }));
}

function createAuthV2Hash(authSaltB64, authKeyB64, clientIterations = KDF_ITERATIONS, pepper) {
  if (!isExactBase64(authSaltB64, 16) || !isExactBase64(authKeyB64, 32) || !Number.isInteger(clientIterations) || clientIterations < 310000 || clientIterations > 2000000) {
    throw Object.assign(new Error("Auth v2 parametreleri geçersiz."), { status: 400 });
  }
  const serverSalt = crypto.randomBytes(16);
  const serverIterations = 100000;
  const secret = resolvePepper(pepper);
  const suffix = secret ? "$p1" : "";
  const keyBytes = Buffer.from(authKeyB64, "base64");
  return new Promise((resolve, reject) => crypto.pbkdf2(keyBytes, serverSalt, serverIterations, 32, "sha256", (err, raw) => {
    keyBytes.fill(0);
    if (err) return reject(err);
    const digest = secret ? applyPepper(raw, secret) : raw;
    const out = `authv2$${authSaltB64}$${clientIterations}$pbkdf2-sha256$${serverIterations}$${serverSalt.toString("base64")}$${digest.toString("base64")}${suffix}`;
    if (digest !== raw) raw.fill(0);
    digest.fill(0);
    resolve(out);
  }));
}

function deriveClientAuthKeyV2(password, authSaltB64, clientIterations = KDF_ITERATIONS) {
  const salt = Buffer.from(authSaltB64, "base64");
  const stretched = crypto.pbkdf2Sync(password, salt, clientIterations, 32, "sha256");
  const derived = Buffer.from(crypto.hkdfSync("sha256", stretched, salt, Buffer.from("kasa-web-auth-v2", "utf8"), 32));
  stretched.fill(0);
  const out = derived.toString("base64");
  derived.fill(0);
  return out;
}

function authHashTag(storedHash) {
  if (!storedHash) return "";
  return crypto.createHash("sha256").update(String(storedHash)).digest("hex").slice(0, 16);
}

module.exports = {
  MIN_LEGACY_KDF_ITERATIONS,
  KDF_ITERATIONS,
  isExactBase64,
  applyPepper,
  parsePasswordHash,
  verifyPassword,
  verifyAuthKeyV2,
  verifyAuthCredential,
  createPasswordHash,
  createAuthV2Hash,
  deriveClientAuthKeyV2,
  authHashTag
};
