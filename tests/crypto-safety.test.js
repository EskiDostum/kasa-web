"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const test = require("node:test");

// IMMUTABLE GOLDEN VECTORS — NEVER regenerate or overwrite these.
// If any test using these fails, backward compatibility with existing user vaults is broken!
const GOLDEN_PASSWORD = "golden-master-password-123";
const GOLDEN_V1 = {
  salt: "AQIDBAUGBwgJCgsMDQ4PEA==",
  payload: "eyJWZXJzaW9uIjoxLCJJViI6IkVSSVRGQlVXRnhnWkdoc2NIUjRmSUE9PSIsIkNpcGhlcnRleHQiOiJMYzcrY2dURGd2Q1BEbXo5anNrSFQvV251RldqcUc0NFJGMlM4T0hQMjdwOEpadWhyRWhmM1FVdHpPTjROVmpGSWhSS0lFeG4ybGVWcE9BRGRKdnErRUZMRndqaUc5OGlWd3pwS0I0bHBEUlRFSXlZdStXYnQwd3VTdW5hR2tMbEdpM3lleWovYkZKMm5FM1d1M0Z6RzZRNkRXVms3VEZGMmJkeGJaZk9lQ3RJcjJuR0RQeTQwRWdaQjQ2VkxQdzZEcTAvRmhwL1VUbWpEOFdjYjJHaGxPakVCQXZ3bDhIenhjVHpIWGNvTXdjPSIsIk1BQyI6ImxFTjRZYUR2c2I3VjFVQmt5R2pOSnhOOW1KM0t5b3hPcklGcW11aStMNW89In0="
};
const GOLDEN_V2 = {
  salt: "ISIjJCUmJygpKissLS4vMA==",
  payload: "eyJWZXJzaW9uIjoyLCJLZGZJdGVyYXRpb25zIjo2MDAwMDAsIklWIjoiTVRJek5EVTJOemc1T2pzOFBUNC9RQT09IiwiQ2lwaGVydGV4dCI6Ik1ybUphNjUrODRaRXV2RTJadWRsa1lscjFjQlF4TEtwVldCbDRBMEcwR1pGSUFlbFkvQzR0d01ZbDBvNFVHaE1TaVJOdUphV0hrTFhoelhXVHh1MWJDMXNaTG9BcWNyYmF4bGNtNVpQcGZpdDQwQUhIeUtPMkRsdWJUZkRidzhBRTJSZktZWVRjamNMZ0dpTHJ4NSs2K2dZakJrVzNlUFY2YXdCeExDUWFKNkJzc1h4QzlJTlNjMkJaSHMxbkJzNktyc2lTS1NBaE9BcjNEYkp3Q2pSbGhiRTN3UmJSWjhtQVRIMHgyU0pkdFpIcXNWMGdRVlRvdHMrYnNNUm01eTJPc3BRTmxyR1JGNTVab1VscDhES1dnPT0iLCJNQUMiOiJaNEZTVG54Z01Wb0lDWFNFWS83MnkxR1pIWG1kNUJCV1pQTVNCNWp4QVlJPSJ9"
};
const GOLDEN_V3 = {
  salt: "QUJDREVGR0hJSktMTU5PUA==",
  payload: "eyJWZXJzaW9uIjozLCJDaXBoZXIiOiJBRVMtMjU2LUdDTSIsIktkZiI6IlBCS0RGMi1TSEEyNTYiLCJLZGZJdGVyYXRpb25zIjo2MDAwMDAsIkhhc1NlY3JldEtleSI6ZmFsc2UsIklWIjoiVVZKVFZGVldWMWhaV2x0YyIsIkNpcGhlcnRleHQiOiJIRFJOSEw3Uk5oOHZnbGtsQXJmU3V2Z0VqZnZzWENzWVJoak9HaGdCSTJqWGx0NXNKU0MzNSsxVUhMOWxrL0x6MVNBblg5MHBYem95bWdDOWV1SUdSNEt3dkI0OE9SenNzY3NxdWdhOFJja3RsU2d2MFVaQXNwa1I1L2JKTDB0KytyK29YOFVjaWlCd2YvWFFWR0lqWHU2NG03NXEwMlRVNituTkxkeWJXUW9FY2tsT3g1cHZJMjJiSGpyVjFaZHUvayt3VkR1dkpZR3d5REFtYy9JRVJuQlczVnplTlFuVGNwTEx6UG8vQzYyUlRnN3JleWowRkdkVTA1Smd0b2FjVlB0aUp4NkcrV1Z5Y0MrcCJ9"
};
const GOLDEN_V3_2SKD = {
  salt: "YWJjZGVmZ2hpamtsbW5vcA==",
  secretKey: "K3-AMFBC-GA7EY-WTIO2-CJFIF-OXTFNQ",
  payload: "eyJWZXJzaW9uIjozLCJDaXBoZXIiOiJBRVMtMjU2LUdDTSIsIktkZiI6IlBCS0RGMi1TSEEyNTYiLCJLZGZJdGVyYXRpb25zIjo2MDAwMDAsIkhhc1NlY3JldEtleSI6dHJ1ZSwiSVYiOiJjWEp6ZEhWMmQzaDVlbnQ4IiwiQ2lwaGVydGV4dCI6Im0yeEZYQ24wNWxldFFVOXF1bkd4NnVPTjVpcnN0Y1JDMXNmVi93NTIxSk9aZ3pzOHczK3RFWHhncEdFbVZmQVV2UTd0VS82MzhaaWtMK1FmYy83MEhiT1BoUlQ3MGxwZUswUVZ5YXQrRXFmS3MvVEVYZjgxVkpqenpoYzhqTDRnRG1Qc3c3dXZwYk5VdnRwVENPaWZ2RURYUHNtcEpoc1JDM0tjekJYU0tZNnRxQUtGWGJsUFRsSlVyOVlXaDFvcWVpV1p0R0JpVFNyOVZmQXJzRldzRmFsVWNWSzZrUHJuVUhNYzVSd01RbWlSZEFwRHQ2RDBVcVdXIn0="
};

function loadCryptoSandbox() {
  const source = fs.readFileSync("public/app.js", "utf8");
  const start = source.indexOf("const ITERATIONS =");
  const stateEnd = source.indexOf("function b64(");
  const cryptoEnd = source.indexOf("function profileKey(");
  const kitStart = source.indexOf("function escapeHtml(");
  const kitEnd = source.indexOf("function finishSecretKeyPrompt(");
  const htmlKitStart = source.indexOf("function buildEmergencyKitHtml(");
  const htmlKitEnd = source.indexOf("function downloadEmergencyKitFile(");
  const store = new Map();
  const sandbox = {
    crypto: require("node:crypto").webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    btoa: s => Buffer.from(s, "binary").toString("base64"),
    atob: s => Buffer.from(s, "base64").toString("binary"),
    db: {
      transaction() {
        const tx = {
          oncomplete: null,
          onerror: null,
          objectStore() {
            return {
              put(v, k) {
                store.set(k, v);
                queueMicrotask(() => tx.oncomplete && tx.oncomplete());
              },
              get(k) {
                const req = { result: store.get(k), onsuccess: null, onerror: null };
                queueMicrotask(() => req.onsuccess && req.onsuccess());
                return req;
              },
              delete(k) {
                store.delete(k);
                queueMicrotask(() => tx.oncomplete && tx.oncomplete());
              }
            };
          }
        };
        return tx;
      }
    }
  };
  const snippet = source.slice(start, source.indexOf("const DB_NAME =")) + "\n"
    + "let db = globalThis.db, vault = { Entries: [], Groups: [\"Kişisel\"] }, keyParts = null, activeSecretKey = \"\";\n"
    + source.slice(stateEnd, cryptoEnd) + "\n"
    + source.slice(kitStart, kitEnd) + "\n"
    + source.slice(htmlKitStart, htmlKitEnd);
  vm.createContext(sandbox);
  vm.runInContext(snippet, sandbox);
  return { sandbox, store };
}

test("frozen golden Version 1 vault (310k PBKDF2) remains permanently decryptable", async () => {
  const { sandbox } = loadCryptoSandbox();
  const info = sandbox.inspectEnvelope(GOLDEN_V1.payload);
  assert.equal(info.version, 1);
  assert.equal(info.kdfIterations, 310000);
  assert.equal(info.needsUpgrade, true);
  const data = await sandbox.decryptEnvelope(GOLDEN_V1.payload, GOLDEN_PASSWORD, GOLDEN_V1.salt);
  assert.equal(data.Entries.length, 1);
  assert.equal(data.Entries[0].Id, "id-v1");
  assert.equal(data.Entries[0].Password, "eski-parola-ğüşiöç");
  assert.equal(data.Entries[0].Type, "login");
  assert.equal(data.Entries[0].Archived, false);
});

test("frozen golden Version 2 vault (600k PBKDF2) remains permanently decryptable and flags v3 upgrade", async () => {
  const { sandbox } = loadCryptoSandbox();
  const info = sandbox.inspectEnvelope(GOLDEN_V2.payload);
  assert.equal(info.version, 2);
  assert.equal(info.kdfIterations, 600000);
  assert.equal(info.needsUpgrade, true);
  const data = await sandbox.decryptEnvelope(GOLDEN_V2.payload, GOLDEN_PASSWORD, GOLDEN_V2.salt);
  assert.equal(data.Entries.length, 1);
  assert.equal(data.Entries[0].Id, "id-v2");
  assert.equal(data.Entries[0].Type, "card");
  assert.equal(data.Entries[0].Fields.expiry, "08/29");
  assert.deepEqual(Array.from(data.Entries[0].Tags), ["banka"]);
});

test("frozen golden Version 3 vault (AES-256-GCM + AAD) remains decryptable and flags 650k upgrade", async () => {
  const { sandbox } = loadCryptoSandbox();
  const info = sandbox.inspectEnvelope(GOLDEN_V3.payload);
  assert.equal(info.version, 3);
  assert.equal(info.cipher, "AES-256-GCM");
  assert.equal(info.kdfIterations, 600000);
  assert.equal(info.hasSecretKey, false);
  assert.equal(info.needsUpgrade, true);
  const data = await sandbox.decryptEnvelope(GOLDEN_V3.payload, GOLDEN_PASSWORD, GOLDEN_V3.salt);
  assert.equal(data.Entries.length, 1);
  assert.equal(data.Entries[0].Id, "id-v3");
  assert.equal(data.Entries[0].Type, "login");
  assert.equal(data.Entries[0].Title, "GCM Kayıt");
  assert.equal(data.Entries[0].Password, "gcm-parola-ğüşiöç");
});

test("frozen golden Version 3 2SKD vault enforces Secret Key and decrypts with valid key", async () => {
  const { sandbox } = loadCryptoSandbox();
  const info = sandbox.inspectEnvelope(GOLDEN_V3_2SKD.payload);
  assert.equal(info.version, 3);
  assert.equal(info.kdfIterations, 600000);
  assert.equal(info.hasSecretKey, true);
  assert.equal(info.needsUpgrade, true);

  await assert.rejects(
    () => sandbox.decryptEnvelope(GOLDEN_V3_2SKD.payload, GOLDEN_PASSWORD, GOLDEN_V3_2SKD.salt),
    err => err.code === "SECRET_KEY_REQUIRED"
  );

  const wrongKey = sandbox.generateSecretKey();
  await assert.rejects(
    () => sandbox.decryptEnvelope(GOLDEN_V3_2SKD.payload, GOLDEN_PASSWORD, GOLDEN_V3_2SKD.salt, wrongKey),
    /Secret Key|değiştirilmiş/
  );

  const looseFormatKey = GOLDEN_V3_2SKD.secretKey.toLowerCase().replace(/-/g, " ");
  const data = await sandbox.decryptEnvelope(GOLDEN_V3_2SKD.payload, GOLDEN_PASSWORD, GOLDEN_V3_2SKD.salt, looseFormatKey);
  assert.equal(data.Entries.length, 1);
  assert.equal(data.Entries[0].Id, "id-v3-sk");
  assert.equal(data.Entries[0].Type, "api");
  assert.equal(data.Entries[0].Title, "2SKD API");
  assert.equal(data.Entries[0].Fields.apiKey, "ak_live");
  assert.equal(data.Entries[0].Fields.secret, "sk_live");
});

test("Version 3 GCM + AAD rejects tampering of salt, headers, IV, ciphertext, and future versions", async () => {
  const { sandbox } = loadCryptoSandbox();
  await assert.rejects(() => sandbox.decryptEnvelope(GOLDEN_V2.payload, "wrong-password", GOLDEN_V2.salt));
  await assert.rejects(() => sandbox.decryptEnvelope(GOLDEN_V3.payload, "wrong-password", GOLDEN_V3.salt));

  // Wrong salt fails AAD check on v3
  await assert.rejects(() => sandbox.decryptEnvelope(GOLDEN_V3.payload, GOLDEN_PASSWORD, GOLDEN_V2.salt), /değiştirilmiş|yanlış/);

  const decodedV3 = JSON.parse(Buffer.from(GOLDEN_V3.payload, "base64").toString("utf8"));
  const badIter = Buffer.from(JSON.stringify({ ...decodedV3, KdfIterations: 600001 })).toString("base64");
  await assert.rejects(() => sandbox.decryptEnvelope(badIter, GOLDEN_PASSWORD, GOLDEN_V3.salt));

  const badSkFlag = Buffer.from(JSON.stringify({ ...decodedV3, HasSecretKey: true })).toString("base64");
  await assert.rejects(() => sandbox.decryptEnvelope(badSkFlag, GOLDEN_PASSWORD, GOLDEN_V3.salt), err => err.code === "SECRET_KEY_REQUIRED");

  const ivBytes = Buffer.from(decodedV3.IV, "base64");
  ivBytes[0] ^= 0x01;
  const badIv = Buffer.from(JSON.stringify({ ...decodedV3, IV: ivBytes.toString("base64") })).toString("base64");
  await assert.rejects(() => sandbox.decryptEnvelope(badIv, GOLDEN_PASSWORD, GOLDEN_V3.salt));

  const ctBytes = Buffer.from(decodedV3.Ciphertext, "base64");
  ctBytes[0] ^= 0xff;
  const badCt = Buffer.from(JSON.stringify({ ...decodedV3, Ciphertext: ctBytes.toString("base64") })).toString("base64");
  await assert.rejects(() => sandbox.decryptEnvelope(badCt, GOLDEN_PASSWORD, GOLDEN_V3.salt));

  const futurePayload = Buffer.from(JSON.stringify({ ...decodedV3, Version: 99 })).toString("base64");
  assert.equal(sandbox.inspectEnvelope(futurePayload), null);
  await assert.rejects(() => sandbox.decryptEnvelope(futurePayload, GOLDEN_PASSWORD, GOLDEN_V3.salt), /desteklenmiyor/);
});

test("Version 1 -> Version 3 migration archives untouched backup and round-trip verifies data", async () => {
  const { sandbox, store } = loadCryptoSandbox();
  const decryptedV1 = await sandbox.decryptEnvelope(GOLDEN_V1.payload, GOLDEN_PASSWORD, GOLDEN_V1.salt);
  vm.runInContext("vault = " + JSON.stringify(decryptedV1), sandbox);
  const result = await sandbox.upgradeLegacySnapshotIfNeeded("user-1", { salt: GOLDEN_V1.salt, payload: GOLDEN_V1.payload, revision: 3, pending: false }, GOLDEN_PASSWORD);
  assert.equal(result.upgraded, true);
  assert.equal(result.snapshot.pending, true);
  assert.equal(result.snapshot.revision, 3);

  const backupKey = Array.from(store.keys()).find(k => k.startsWith("pre-migration:user-1:v1-310000:"));
  assert.ok(backupKey, "original untouched v1 backup must be archived in IndexedDB");
  assert.equal(store.get(backupKey).payload, GOLDEN_V1.payload);

  const infoV3 = sandbox.inspectEnvelope(result.snapshot.payload);
  assert.equal(infoV3.version, 3);
  assert.equal(infoV3.cipher, "AES-256-GCM");
  assert.equal(infoV3.kdfIterations, 650000);
  assert.equal(infoV3.hasSecretKey, false);
  assert.equal(infoV3.needsUpgrade, false);
  const reDecrypted = await sandbox.decryptEnvelope(result.snapshot.payload, GOLDEN_PASSWORD, result.snapshot.salt);
  assert.equal(JSON.stringify(reDecrypted), JSON.stringify(decryptedV1));
});

test("Version 2 -> Version 3 migration archives untouched backup and round-trip verifies data", async () => {
  const { sandbox, store } = loadCryptoSandbox();
  const decryptedV2 = await sandbox.decryptEnvelope(GOLDEN_V2.payload, GOLDEN_PASSWORD, GOLDEN_V2.salt);
  vm.runInContext("vault = " + JSON.stringify(decryptedV2), sandbox);
  const result = await sandbox.upgradeLegacySnapshotIfNeeded("user-2", { salt: GOLDEN_V2.salt, payload: GOLDEN_V2.payload, revision: 7, pending: false }, GOLDEN_PASSWORD);
  assert.equal(result.upgraded, true);

  const backupKey = Array.from(store.keys()).find(k => k.startsWith("pre-migration:user-2:v2-600000:"));
  assert.ok(backupKey, "original untouched v2 backup must be archived in IndexedDB");
  assert.equal(store.get(backupKey).payload, GOLDEN_V2.payload);

  const infoV3 = sandbox.inspectEnvelope(result.snapshot.payload);
  assert.equal(infoV3.version, 3);
  assert.equal(infoV3.cipher, "AES-256-GCM");
  assert.equal(infoV3.kdfIterations, 650000);
  assert.equal(infoV3.needsUpgrade, false);
  const reDecrypted = await sandbox.decryptEnvelope(result.snapshot.payload, GOLDEN_PASSWORD, result.snapshot.salt);
  assert.equal(JSON.stringify(reDecrypted), JSON.stringify(decryptedV2));
});

test("server validateVaultPayload accepts v1/v2/v3/2SKD and rejects malformed or future envelopes", () => {
  const { validateVaultPayload } = require("../server.js");
  assert.doesNotThrow(() => validateVaultPayload({ salt: GOLDEN_V1.salt, payload: GOLDEN_V1.payload, expectedRevision: 0 }));
  assert.doesNotThrow(() => validateVaultPayload({ salt: GOLDEN_V2.salt, payload: GOLDEN_V2.payload, expectedRevision: 1 }));
  assert.doesNotThrow(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: GOLDEN_V3.payload, expectedRevision: 2 }));
  assert.doesNotThrow(() => validateVaultPayload({ salt: GOLDEN_V3_2SKD.salt, payload: GOLDEN_V3_2SKD.payload, expectedRevision: 3 }));

  const v3Box = JSON.parse(Buffer.from(GOLDEN_V3.payload, "base64").toString("utf8"));
  const encode = obj => Buffer.from(JSON.stringify(obj)).toString("base64");

  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, Version: 4 }), expectedRevision: 0 }));
  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, Cipher: "AES-128-GCM" }), expectedRevision: 0 }));
  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, HasSecretKey: "yes" }), expectedRevision: 0 }));
  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, KdfIterations: 100000 }), expectedRevision: 0 }));
  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, KdfIterations: 3000000 }), expectedRevision: 0 }));
  assert.throws(() => validateVaultPayload({ salt: GOLDEN_V3.salt, payload: encode({ ...v3Box, IV: Buffer.alloc(16).toString("base64") }), expectedRevision: 0 }));
});

test("server checkVaultTransition blocks version, KDF, and Secret Key downgrades", () => {
  const { checkVaultTransition } = require("../server.js");
  const v3Box = JSON.parse(Buffer.from(GOLDEN_V3.payload, "base64").toString("utf8"));
  const encode = obj => Buffer.from(JSON.stringify(obj)).toString("base64");
  const v3_650k = encode({ ...v3Box, KdfIterations: 650000 });
  const v3_600k = encode({ ...v3Box, KdfIterations: 600000 });

  assert.doesNotThrow(() => checkVaultTransition(GOLDEN_V1.payload, GOLDEN_V2.payload));
  assert.doesNotThrow(() => checkVaultTransition(GOLDEN_V2.payload, GOLDEN_V3.payload));
  assert.doesNotThrow(() => checkVaultTransition(v3_600k, v3_650k));
  assert.doesNotThrow(() => checkVaultTransition(GOLDEN_V3.payload, GOLDEN_V3_2SKD.payload));

  assert.throws(() => checkVaultTransition(GOLDEN_V3.payload, GOLDEN_V2.payload), err => err.status === 409);
  assert.throws(() => checkVaultTransition(GOLDEN_V3.payload, GOLDEN_V1.payload), err => err.status === 409);
  assert.throws(() => checkVaultTransition(v3_650k, v3_600k), err => err.status === 409);
  assert.throws(() => checkVaultTransition(GOLDEN_V3_2SKD.payload, GOLDEN_V3.payload), err => err.status === 409);
  assert.doesNotThrow(() => checkVaultTransition(GOLDEN_V3_2SKD.payload, GOLDEN_V3.payload, { allowDisableSecretKey: true }));
});

test("Emergency Kit HTML escapes account data and contains no inline script", () => {
  const { sandbox } = loadCryptoSandbox();
  const html = sandbox.buildEmergencyKitHtml("<script>alert(1)</script> & 'ali'", GOLDEN_V3_2SKD.secretKey, "2026-12-31");
  assert.doesNotMatch(html, /<script/i);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt; &amp; &#39;ali&#39;/);
  assert.match(html, /K3-AMFBC-GA7EY-WTIO2-CJFIF-OXTFNQ/);
  assert.match(html, /Ana Parola/);
});

test("app.js enforces round-trip verification before writes, offline authIterations, and pre-migration backups", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  assert.match(app, /authIterations: ITERATIONS/);
  assert.match(app, /cachedUser\.authIterations/);
  assert.match(app, /verifyPayloadWithCurrentKeys\(newPayload, vault, newSalt\)/);
  assert.match(app, /verifyPayloadWithCurrentKeys\(payload, vault, snapshot\.salt\)/);
  assert.match(app, /upgradeLegacySnapshotIfNeeded\(/);
  assert.match(app, /archivePreMigrationCopy\(/);
  assert.match(app, /deriveV3VaultKey\(/);
});
