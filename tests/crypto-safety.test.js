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

function loadCryptoSandbox() {
  const source = fs.readFileSync("public/app.js", "utf8");
  const start = source.indexOf("const ITERATIONS =");
  const stateEnd = source.indexOf("function b64(");
  const cryptoEnd = source.indexOf("function profileKey(");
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
              }
            };
          }
        };
        return tx;
      }
    }
  };
  const snippet = source.slice(start, source.indexOf("const DB_NAME =")) + "\n"
    + "let db = globalThis.db, vault = { Entries: [], Groups: [\"Kişisel\"] }, keyParts = null;\n"
    + source.slice(stateEnd, cryptoEnd);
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

test("frozen golden Version 2 vault (600k PBKDF2) remains permanently decryptable", async () => {
  const { sandbox } = loadCryptoSandbox();
  const info = sandbox.inspectEnvelope(GOLDEN_V2.payload);
  assert.equal(info.version, 2);
  assert.equal(info.kdfIterations, 600000);
  assert.equal(info.needsUpgrade, false);
  const data = await sandbox.decryptEnvelope(GOLDEN_V2.payload, GOLDEN_PASSWORD, GOLDEN_V2.salt);
  assert.equal(data.Entries.length, 1);
  assert.equal(data.Entries[0].Id, "id-v2");
  assert.equal(data.Entries[0].Type, "card");
  assert.equal(data.Entries[0].Fields.expiry, "08/29");
  assert.deepEqual(Array.from(data.Entries[0].Tags), ["banka"]);
});

test("decryptEnvelope fails closed on wrong password, tampered ciphertext, and unknown future version", async () => {
  const { sandbox } = loadCryptoSandbox();
  await assert.rejects(() => sandbox.decryptEnvelope(GOLDEN_V2.payload, "wrong-password", GOLDEN_V2.salt));

  const decoded = JSON.parse(Buffer.from(GOLDEN_V2.payload, "base64").toString("utf8"));
  const cipherBytes = Buffer.from(decoded.Ciphertext, "base64");
  cipherBytes[0] ^= 0xff;
  const tamperedPayload = Buffer.from(JSON.stringify({ ...decoded, Ciphertext: cipherBytes.toString("base64") })).toString("base64");
  await assert.rejects(() => sandbox.decryptEnvelope(tamperedPayload, GOLDEN_PASSWORD, GOLDEN_V2.salt), /değiştirilmiş|yanlış/);

  const futurePayload = Buffer.from(JSON.stringify({ ...decoded, Version: 99 })).toString("base64");
  assert.equal(sandbox.inspectEnvelope(futurePayload), null);
  await assert.rejects(() => sandbox.decryptEnvelope(futurePayload, GOLDEN_PASSWORD, GOLDEN_V2.salt), /desteklenmiyor/);
});

test("Version 1 -> Version 2 migration archives untouched backup and round-trip verifies data", async () => {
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

  const infoV2 = sandbox.inspectEnvelope(result.snapshot.payload);
  assert.equal(infoV2.version, 2);
  assert.equal(infoV2.needsUpgrade, false);
  const reDecrypted = await sandbox.decryptEnvelope(result.snapshot.payload, GOLDEN_PASSWORD, result.snapshot.salt);
  assert.equal(JSON.stringify(reDecrypted), JSON.stringify(decryptedV1));
});

test("app.js enforces round-trip verification before writes and stores authIterations offline", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  assert.match(app, /authIterations: ITERATIONS/);
  assert.match(app, /cachedUser\.authIterations/);
  assert.match(app, /verifyPayloadWithCurrentKeys\(newPayload, vault\)/);
  assert.match(app, /verifyPayloadWithCurrentKeys\(payload, vault\)/);
  assert.match(app, /upgradeLegacySnapshotIfNeeded\(/);
});
