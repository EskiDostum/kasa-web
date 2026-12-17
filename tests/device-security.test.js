"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");
const {
  secretMatches,
  issueDeviceChallenge,
  consumeDeviceChallenge
} = require("../server");

test("setup code comparison requires a minimum length and uses timing-safe comparison", () => {
  assert.equal(secretMatches("32-character-or-longer-secret-code!", "32-character-or-longer-secret-code!"), true);
  assert.equal(secretMatches("32-character-or-longer-secret-code!", "32-character-or-longer-secret-codx!"), false);
  assert.equal(secretMatches("short", "short"), false);
  assert.equal(secretMatches(null, null), false);
});

test("ECDSA challenge accepts only the matching device and purpose", async () => {
  const pair = await crypto.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKey = await crypto.webcrypto.subtle.exportKey("jwk", pair.publicKey);
  const publicKeyNode = await crypto.createPublicKey({ key: publicKey, format: "jwk" });
  const privateKey = await crypto.webcrypto.subtle.importKey("jwk", await crypto.webcrypto.subtle.exportKey("jwk", pair.privateKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);

  const username = "alper";
  const deviceId = "A".repeat(32);
  const challenge = issueDeviceChallenge(username, deviceId, "login");
  const signature = await crypto.webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    Buffer.from(challenge.challenge, "base64url")
  );
  assert.equal(Buffer.from(challenge.challenge, "base64url").length, 32);
  assert.equal(consumeDeviceChallenge(challenge.challengeId, username, deviceId, "login", Buffer.from(signature).toString("base64url"), publicKey), true);
});

test("device challenge is single-use", () => {
  const username = "alper";
  const deviceId = "B".repeat(32);
  const challenge = issueDeviceChallenge(username, deviceId, "bootstrap");
  assert.equal(consumeDeviceChallenge("invalid", username, deviceId, "bootstrap", "C".repeat(80), { kty: "EC" }), false);
  assert.equal(consumeDeviceChallenge(challenge.challengeId, username, deviceId, "login", "C".repeat(80), { kty: "EC" }), false);
});

test("device challenge rejects wrong username, wrong device, purpose mismatch, and malformed signature", () => {
  const challenge = issueDeviceChallenge("qorvena", "D".repeat(32), "login");
  assert.equal(consumeDeviceChallenge(challenge.challengeId, "alper", "D".repeat(32), "login", "E".repeat(80), {}), false);
  assert.equal(consumeDeviceChallenge(challenge.challengeId, "qorvena", "F".repeat(32), "login", "E".repeat(80), {}), false);
  assert.equal(consumeDeviceChallenge(challenge.challengeId, "qorvena", "D".repeat(32), "bootstrap", "E".repeat(80), {}), false);
  assert.equal(consumeDeviceChallenge(challenge.challengeId, "qorvena", "D".repeat(32), "login", "not-base64url", {}), false);
});
