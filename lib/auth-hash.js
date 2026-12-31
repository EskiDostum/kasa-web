"use strict";

const crypto = require("node:crypto");

const KDF_ITERATIONS = 600000;

function isExactBase64(value, byteLength) {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  const buf = Buffer.from(value, "base64");
  return buf.length === byteLength && buf.toString("base64") === value;
}

function parsePasswordHash(value) {
  const fields = String(value).split("$");
  if (fields.length === 4 && fields[0] === "pbkdf2-sha256") {
    const iterations = Number(fields[1]);
    const salt = Buffer.from(fields[2], "base64");
    const digest = Buffer.from(fields[3], "base64");
    if (!Number.isInteger(iterations) || iterations < KDF_ITERATIONS || iterations > 1200000 || salt.length < 16 || digest.length !== 32 || salt.toString("base64") !== fields[2] || digest.toString("base64") !== fields[3]) return null;
    return { mode: "legacy", iterations, salt, digest };
  }
  if (fields.length === 7 && fields[0] === "authv2" && fields[3] === "pbkdf2-sha256") {
    const authSalt = fields[1];
    const clientIterations = Number(fields[2]);
    const serverIterations = Number(fields[4]);
    const salt = Buffer.from(fields[5], "base64");
    const digest = Buffer.from(fields[6], "base64");
    if (!isExactBase64(authSalt, 16) || !Number.isInteger(clientIterations) || clientIterations < 310000 || clientIterations > 2000000 || !Number.isInteger(serverIterations) || serverIterations < 100000 || serverIterations > 1200000 || salt.length < 16 || digest.length !== 32 || salt.toString("base64") !== fields[5] || digest.toString("base64") !== fields[6]) return null;
    return { mode: "v2", authSalt, clientIterations, iterations: serverIterations, salt, digest };
  }
  return null;
}

function verifyPassword(password, value) {
  const parsed = parsePasswordHash(value);
  if (!parsed || parsed.mode !== "legacy" || typeof password !== "string" || password.length > 1024) return Promise.resolve(false);
  return new Promise((resolve, reject) => crypto.pbkdf2(password, parsed.salt, parsed.iterations, 32, "sha256", (err, actual) => {
    if (err) return reject(err);
    resolve(crypto.timingSafeEqual(actual, parsed.digest));
  }));
}

function verifyAuthKeyV2(authKeyB64, value) {
  const parsed = parsePasswordHash(value);
  if (!parsed || parsed.mode !== "v2" || !isExactBase64(authKeyB64, 32)) return Promise.resolve(false);
  const keyBytes = Buffer.from(authKeyB64, "base64");
  return new Promise((resolve, reject) => crypto.pbkdf2(keyBytes, parsed.salt, parsed.iterations, 32, "sha256", (err, actual) => {
    keyBytes.fill(0);
    if (err) return reject(err);
    resolve(crypto.timingSafeEqual(actual, parsed.digest));
  }));
}

function verifyAuthCredential(body, storedHash) {
  const parsed = parsePasswordHash(storedHash);
  if (!parsed) return Promise.resolve(false);
  if (parsed.mode === "v2") return verifyAuthKeyV2(body?.authKey, storedHash);
  const password = typeof body === "string" ? body : (typeof body?.password === "string" ? body.password : "");
  return verifyPassword(password, storedHash);
}

function createPasswordHash(password) {
  const salt = crypto.randomBytes(16);
  return new Promise((resolve, reject) => crypto.pbkdf2(password, salt, KDF_ITERATIONS, 32, "sha256", (err, digest) => {
    if (err) return reject(err);
    resolve(`pbkdf2-sha256$${KDF_ITERATIONS}$${salt.toString("base64")}$${digest.toString("base64")}`);
  }));
}

function createAuthV2Hash(authSaltB64, authKeyB64, clientIterations = KDF_ITERATIONS) {
  if (!isExactBase64(authSaltB64, 16) || !isExactBase64(authKeyB64, 32) || !Number.isInteger(clientIterations) || clientIterations < 310000 || clientIterations > 2000000) {
    throw Object.assign(new Error("Auth v2 parametreleri geçersiz."), { status: 400 });
  }
  const serverSalt = crypto.randomBytes(16);
  const serverIterations = 100000;
  const keyBytes = Buffer.from(authKeyB64, "base64");
  return new Promise((resolve, reject) => crypto.pbkdf2(keyBytes, serverSalt, serverIterations, 32, "sha256", (err, digest) => {
    keyBytes.fill(0);
    if (err) return reject(err);
    resolve(`authv2$${authSaltB64}$${clientIterations}$pbkdf2-sha256$${serverIterations}$${serverSalt.toString("base64")}$${digest.toString("base64")}`);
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
  KDF_ITERATIONS,
  isExactBase64,
  parsePasswordHash,
  verifyPassword,
  verifyAuthKeyV2,
  verifyAuthCredential,
  createPasswordHash,
  createAuthV2Hash,
  deriveClientAuthKeyV2,
  authHashTag
};
