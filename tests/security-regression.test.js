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

test("syncNow pushes local pending edits on matching revision and flags conflict only on revision mismatch or 409 race", async () => {
  const vm = require("node:vm");
  const source = fs.readFileSync("public/app.js", "utf8");
  const fnStart = source.indexOf("async function syncNow()");
  const fnEnd = source.indexOf("function startSyncLoop()");
  const syncSrc = source.slice(fnStart, fnEnd);

  async function runScenario({ localSnapshot, remoteVault, putHandler }) {
    const store = new Map();
    const statuses = [];
    const toasts = [];
    const calls = [];
    let conflictsShown = 0;
    const sandbox = {
      user: { id: "u1", username: "alper" },
      snapshot: { ...localSnapshot },
      syncing: false,
      navigator: { onLine: true },
      checkIdleLock: () => false,
      logout: () => {},
      message: () => {},
      vaultKey: id => "vault:" + id,
      putLocal: async (k, v) => { store.set(k, v); },
      recordSecurityState: async () => {},
      detectSecurityDowngrade: async () => null,
      status: (text, kind) => statuses.push({ text, kind }),
      toast: text => toasts.push(text),
      showConflictPrompt: () => { conflictsShown += 1; },
      setTimeout: fn => fn(),
      api: async (url, opts) => {
        calls.push({ url, method: opts?.method || "GET", body: opts?.body ? JSON.parse(opts.body) : null });
        if (!opts || !opts.method) return { userId: "u1", vault: remoteVault };
        if (opts.method === "PUT") return putHandler(JSON.parse(opts.body));
        throw new Error("unexpected api call");
      }
    };
    vm.createContext(sandbox);
    vm.runInContext(syncSrc, sandbox);
    await sandbox.syncNow();
    return { snapshot: sandbox.snapshot, store, statuses, toasts, calls, conflictsShown };
  }

  // 1. Local pending edit at SAME revision MUST push PUT /api/vault (no false conflict!)
  const pushed = await runScenario({
    localSnapshot: { salt: "s1", payload: "new-encrypted-payload", revision: 5, pending: true },
    remoteVault: { salt: "s1", payload: "old-encrypted-payload", revision: 5 },
    putHandler: body => ({ conflict: false, current: { salt: body.salt, payload: body.payload, revision: 6 } })
  });
  assert.equal(pushed.calls.length, 2);
  assert.equal(pushed.calls[1].method, "PUT");
  assert.equal(pushed.calls[1].body.expectedRevision, 5);
  assert.equal(pushed.snapshot.revision, 6);
  assert.equal(pushed.snapshot.pending, false);
  assert.equal(pushed.conflictsShown, 0);
  assert.equal(pushed.store.has("conflict:u1"), false);

  // 2. Remote revision advanced MUST trigger conflict and NOT overwrite remote
  const conflict = await runScenario({
    localSnapshot: { salt: "s1", payload: "local-edit", revision: 5, pending: true },
    remoteVault: { salt: "s1", payload: "other-device-edit", revision: 6 },
    putHandler: () => { throw new Error("must not PUT on revision mismatch"); }
  });
  assert.equal(conflict.calls.length, 1);
  assert.equal(conflict.conflictsShown, 1);
  assert.equal(conflict.store.get("conflict:u1").revision, 6);

  // 3. Identical revision+salt+payload clears pending without unnecessary PUT
  const noop = await runScenario({
    localSnapshot: { salt: "s1", payload: "same", revision: 5, pending: true },
    remoteVault: { salt: "s1", payload: "same", revision: 5 },
    putHandler: () => { throw new Error("must not PUT identical payload"); }
  });
  assert.equal(noop.calls.length, 1);
  assert.equal(noop.snapshot.pending, false);
  assert.equal(noop.conflictsShown, 0);

  // 4. Concurrent PUT returning 409 conflict saves current remote copy cleanly
  const raced = await runScenario({
    localSnapshot: { salt: "s1", payload: "local-edit", revision: 5, pending: true },
    remoteVault: { salt: "s1", payload: "old", revision: 5 },
    putHandler: () => {
      const err = new Error("Conflict");
      err.status = 409;
      err.body = { conflict: true, current: { salt: "s1", payload: "raced-remote", revision: 6 } };
      throw err;
    }
  });
  assert.equal(raced.conflictsShown, 1);
  assert.equal(raced.store.get("conflict:u1").payload, "raced-remote");
  assert.equal(raced.snapshot.pending, true);
});
