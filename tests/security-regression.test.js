"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const {
  server,
  parsePasswordHash,
  canRestoreHistorySnapshot,
  tursoEndpoint,
  checkOrigin,
  writeVault
} = require("../server");

test("password hash parser rejects malformed salts and digests", () => {
  assert.equal(parsePasswordHash("plaintext"), null);
  assert.equal(parsePasswordHash("pbkdf2-sha256$599999$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), null);
  assert.equal(parsePasswordHash("pbkdf2-sha256$600000$bad$bad"), null);
  assert.ok(parsePasswordHash("pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
});

test("Turso URL rejects redirects and non-Turso hosts", () => {
  assert.equal(tursoEndpoint("https://account.turso.io"), "https://account.turso.io/v2/pipeline");
  assert.throws(() => tursoEndpoint("http://account.turso.io"));
  assert.throws(() => tursoEndpoint("https://evil.example"));
  assert.throws(() => tursoEndpoint("https://account.turso.io@evil.example"));
  assert.throws(() => tursoEndpoint("https://account.turso.io:443"));
});

test("mutating requests require exact Origin", () => {
  assert.equal(checkOrigin({ headers: { origin: "https://example.com", "sec-fetch-site": "same-origin" } }), false);
  assert.equal(checkOrigin({ headers: { "sec-fetch-site": "same-origin" } }), false);
  assert.equal(checkOrigin({ headers: { origin: "http://localhost:8787", "sec-fetch-site": "none" } }), true);
});

test("vault history cannot be restored under a changed master password", () => {
  assert.equal(canRestoreHistorySnapshot({ passwordHash: "hash-a" }, "hash-a"), true);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: "hash-a" }, "hash-b"), false);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: null }, "hash-b"), true);
  assert.equal(canRestoreHistorySnapshot(null, "hash-b"), false);
});

test("local conflict resolution requires a forced revision-checked upload", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  assert.match(app, /forcePush: true/);
  assert.match(app, /if \(snapshot\.forcePush\)/);
  assert.match(app, /expectedRevision: snapshot\.revision/);
});

test("history restore and snapshot routes reject password-mismatched snapshots", () => {
  const serverSource = fs.readFileSync("server.js", "utf8");
  assert.match(serverSource, /canRestoreHistorySnapshot\(historic, currentHash\)/);
  assert.match(serverSource, /Bu sürüm mevcut ana parola ile açılabilir değil/);
});

test("writeVault rejects malformed salt and payload", async () => {
  await assert.rejects(
    () => writeVault({ id: "default", url: "https://account.turso.io", token: "test" }, {
      salt: "not-base64",
      payload: "not-base64",
      expectedRevision: 0
    }),
    error => error.status === 400
  );
});

test("server exposes mutation blocks that require origin checks", async t => {
  await new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", resolve);
    server.once("error", reject);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/api/password/change`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}"
  });
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("cache-control"), "no-store, private");
});
