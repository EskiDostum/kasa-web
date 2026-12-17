"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createPasswordHash, getAccountPasswordHash, parsePasswordHash, rotateVaultPassword, verifyPassword } = require("../server");

function installTursoResponse(t, result) {
  const originalFetch = global.fetch;
  global.fetch = async () => ({ ok: true, json: async () => ({ results: [{ type: "ok", response: { result } }] }) });
  t.after(() => { global.fetch = originalFetch; });
}

function text(value) { return { type: "text", value }; }

test("new password verifiers are salted PBKDF2 hashes", async () => {
  const password = "new-web-master-password";
  const hash = await createPasswordHash(password);
  assert.ok(parsePasswordHash(hash));
  assert.equal(await verifyPassword(password, hash), true);
  assert.equal(await verifyPassword("incorrect-password", hash), false);
});

test("stored verifier takes precedence over the Render fallback", async t => {
  installTursoResponse(t, { rows: [[text("stored-pbkdf2-hash")]] });
  const account = { id: "default", hash: "render-fallback", url: "https://account.turso.io", token: "test-token" };
  assert.equal(await getAccountPasswordHash(account), "stored-pbkdf2-hash");
});

test("vault and password verifier update in one revision-checked SQL statement", async t => {
  const salt = Buffer.alloc(16, 7).toString("base64");
  const iv = Buffer.alloc(16).toString("base64");
  const payload = Buffer.from(JSON.stringify({ Version: 2, KdfIterations: 600000, IV: iv, Ciphertext: iv, MAC: Buffer.alloc(32).toString("base64") })).toString("base64");
  const passwordHash = "pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const sqlCalls = [];
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    const statement = JSON.parse(options.body).requests[0].stmt;
    sqlCalls.push(statement);
    const result = sqlCalls.length === 1
      ? { affected_row_count: 1, rows: [] }
      : { affected_row_count: 0, rows: [[text(salt), text(payload), { type: "integer", value: "4" }]] };
    return { ok: true, json: async () => ({ results: [{ type: "ok", response: { result } }] }) };
  };
  t.after(() => { global.fetch = originalFetch; });

  const result = await rotateVaultPassword(
    { id: "default", url: "https://account.turso.io", token: "test-token" },
    { salt, payload, expectedRevision: 3 },
    passwordHash
  );

  assert.equal(result.conflict, false);
  assert.equal(result.current.revision, 4);
  assert.equal(Object.hasOwn(result.current, "passwordHash"), false);
  assert.match(sqlCalls[0].sql, /SET vault_salt=\?,payload=\?,revision=revision\+1,password_hash=\?/);
  assert.deepEqual(sqlCalls[0].args.map(arg => arg.value), [salt, payload, passwordHash, "default", "3"]);
});

test("concurrent vault changes prevent password verifier rotation", async t => {
  const salt = Buffer.alloc(16, 8).toString("base64");
  const payload = Buffer.from(JSON.stringify({ Version: 2, KdfIterations: 600000, IV: Buffer.alloc(16).toString("base64"), Ciphertext: Buffer.alloc(16).toString("base64"), MAC: Buffer.alloc(32).toString("base64") })).toString("base64");
  let callCount = 0;
  const originalFetch = global.fetch;
  global.fetch = async () => {
    callCount++;
    const result = callCount === 1
      ? { affected_row_count: 0, rows: [] }
      : { affected_row_count: 0, rows: [[text(salt), text(payload), { type: "integer", value: "4" }]] };
    return { ok: true, json: async () => ({ results: [{ type: "ok", response: { result } }] }) };
  };
  t.after(() => { global.fetch = originalFetch; });

  const result = await rotateVaultPassword(
    { id: "default", url: "https://account.turso.io", token: "test-token" },
    { salt, payload, expectedRevision: 3 },
    "new-password-hash"
  );

  assert.equal(result.conflict, true);
  assert.equal(result.current.revision, 4);
});
