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
  let updated = false;
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    const statement = JSON.parse(options.body).requests[0].stmt;
    sqlCalls.push(statement);
    let result;
    if (statement.sql.startsWith("SELECT vault_salt")) {
      const row = [text(salt), text(payload), { type: "integer", value: updated ? "4" : "3" }];
      if (statement.sql.includes("password_hash")) row.push(text(passwordHash));
      result = { affected_row_count: 0, rows: [row] };
    }
    else if (statement.sql.startsWith("SELECT password_hash")) result = { affected_row_count: 0, rows: [[text(passwordHash)]] };
    else if (statement.sql.startsWith("UPDATE kasa_vault")) { updated = true; result = { affected_row_count: 1, rows: [] }; }
    else result = { affected_row_count: 1, rows: [] };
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
  const updateCall = sqlCalls.find(call => call.sql.startsWith("UPDATE kasa_vault"));
  assert.match(updateCall.sql, /SET vault_salt=\?,payload=\?,revision=revision\+1,password_hash=\?/);
  assert.deepEqual(updateCall.args.map(arg => arg.value), [salt, payload, passwordHash, "default", "3"]);
});

test("concurrent vault changes prevent password verifier rotation", async t => {
  const salt = Buffer.alloc(16, 8).toString("base64");
  const payload = Buffer.from(JSON.stringify({ Version: 2, KdfIterations: 600000, IV: Buffer.alloc(16).toString("base64"), Ciphertext: Buffer.alloc(16).toString("base64"), MAC: Buffer.alloc(32).toString("base64") })).toString("base64");
  let callCount = 0;
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    const statement = JSON.parse(options.body).requests[0].stmt;
    callCount++;
    const result = statement.sql.startsWith("SELECT vault_salt")
      ? { affected_row_count: 0, rows: [[text(salt), text(payload), { type: "integer", value: "4" }]] }
      : { affected_row_count: 0, rows: [] };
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
