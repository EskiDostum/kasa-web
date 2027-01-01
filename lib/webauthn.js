"use strict";

const crypto = require("node:crypto");

function sha256Buf(data) {
  return crypto.createHash("sha256").update(data).digest();
}

function base64urlToBuf(value, label = "WebAuthn verisi") {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) throw new Error(`${label} geçersiz.`);
  return Buffer.from(value, "base64url");
}

function parseAuthenticatorData(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 37) throw new Error("WebAuthn authenticatorData geçersiz.");
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const signCount = buf.readUInt32BE(33);
  return { rpIdHash, flags, userPresent: !!(flags & 0x01), userVerified: !!(flags & 0x04), signCount };
}

function verifyWebAuthnClientData(clientDataB64u, expectedType, expectedChallenge, expectedOrigin, secretMatchesFn) {
  const clientBuf = base64urlToBuf(clientDataB64u, "clientDataJSON");
  let data;
  try { data = JSON.parse(clientBuf.toString("utf8")); } catch { throw new Error("WebAuthn clientDataJSON okunamadı."); }
  if (!data || data.type !== expectedType || data.origin !== expectedOrigin || data.crossOrigin === true) throw new Error("WebAuthn kaynak veya tür doğrulanamadı.");
  const matches = typeof secretMatchesFn === "function"
    ? secretMatchesFn(expectedChallenge, data.challenge)
    : (typeof data.challenge === "string" && data.challenge.length === expectedChallenge.length && crypto.timingSafeEqual(Buffer.from(data.challenge), Buffer.from(expectedChallenge)));
  if (!matches) throw new Error("WebAuthn challenge uyuşmuyor.");
  return clientBuf;
}

function verifyWebAuthnRegistration(input, expected) {
  verifyWebAuthnClientData(input?.clientDataJSON, "webauthn.create", expected.expectedChallenge, expected.expectedOrigin, expected.secretMatches);
  const authBuf = base64urlToBuf(input?.authenticatorData, "authenticatorData");
  const authData = parseAuthenticatorData(authBuf);
  const expectedHash = sha256Buf(expected.expectedRpId);
  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedHash)) throw new Error("WebAuthn rpIdHash uyuşmuyor.");
  if (!authData.userPresent) throw new Error("WebAuthn kullanıcı onayı (UP) eksik.");
  const spkiBuf = base64urlToBuf(input?.publicKeySpki, "publicKeySpki");
  const pubKey = crypto.createPublicKey({ key: spkiBuf, format: "der", type: "spki" });
  if (pubKey.asymmetricKeyType === "ec") {
    if (pubKey.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new Error("Yalnızca P-256 (prime256v1) EC passkey anahtarları desteklenir.");
    }
  } else if (pubKey.asymmetricKeyType === "rsa") {
    if (Number(pubKey.asymmetricKeyDetails?.modulusLength || 0) < 2048) {
      throw new Error("RSA passkey anahtarı en az 2048 bit olmalıdır.");
    }
  } else {
    throw new Error("Desteklenmeyen passkey anahtar türü.");
  }
  return { signCount: authData.signCount, publicKeySpki: spkiBuf.toString("base64url") };
}

function verifyWebAuthnAssertion(input, expected) {
  const clientBuf = verifyWebAuthnClientData(input?.clientDataJSON, "webauthn.get", expected.expectedChallenge, expected.expectedOrigin, expected.secretMatches);
  const authBuf = base64urlToBuf(input?.authenticatorData, "authenticatorData");
  const authData = parseAuthenticatorData(authBuf);
  const expectedHash = sha256Buf(expected.expectedRpId);
  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedHash)) throw new Error("WebAuthn rpIdHash uyuşmuyor.");
  if (!authData.userPresent) throw new Error("WebAuthn kullanıcı onayı (UP) eksik.");
  const spkiBuf = base64urlToBuf(expected.publicKeySpki, "publicKeySpki");
  const pubKey = crypto.createPublicKey({ key: spkiBuf, format: "der", type: "spki" });
  const sigBuf = base64urlToBuf(input?.signature, "signature");
  const signedData = Buffer.concat([authBuf, sha256Buf(clientBuf)]);
  if (!crypto.verify("sha256", signedData, pubKey, sigBuf)) throw new Error("WebAuthn imzası geçersiz.");
  const stored = Number(expected.storedSignCount || 0);
  if ((stored > 0 || authData.signCount > 0) && authData.signCount <= stored) throw new Error("WebAuthn sayaç değeri geri gitmiş (olası klon anahtar).");
  return { signCount: authData.signCount };
}

module.exports = {
  sha256Buf,
  base64urlToBuf,
  parseAuthenticatorData,
  verifyWebAuthnClientData,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion
};
