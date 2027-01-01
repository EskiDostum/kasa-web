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

  // 5. Equal revision with different payload when NOT pending MUST flag conflict
  const tampered = await runScenario({
    localSnapshot: { salt: "s1", payload: "local-verified", revision: 5, pending: false },
    remoteVault: { salt: "s1", payload: "server-swapped-same-rev", revision: 5 },
    putHandler: () => { throw new Error("must not PUT"); }
  });
  assert.equal(tampered.conflictsShown, 1);
  assert.equal(tampered.store.get("conflict:u1").payload, "server-swapped-same-rev");
  assert.equal(tampered.snapshot.payload, "local-verified");
});

test("resolveClientIterations blocks downgrades below 650k or current authv2 iterations", () => {
  const { resolveClientIterations } = require("../server");
  const salt = "AAAAAAAAAAAAAAAAAAAAAA==";
  const digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const v2At800k = `authv2$${salt}$800000$pbkdf2-sha256$100000$${salt}$${digest}`;
  const legacyAt600k = `pbkdf2-sha256$600000$${salt}$${digest}`;

  assert.equal(resolveClientIterations(undefined, legacyAt600k), 650000);
  assert.equal(resolveClientIterations(650000, legacyAt600k), 650000);
  assert.equal(resolveClientIterations(700000, legacyAt600k), 700000);
  assert.throws(() => resolveClientIterations(310000, legacyAt600k), err => err.status === 409);
  assert.throws(() => resolveClientIterations(600000, legacyAt600k), err => err.status === 409);

  assert.equal(resolveClientIterations(undefined, v2At800k), 800000);
  assert.equal(resolveClientIterations(800000, v2At800k), 800000);
  assert.throws(() => resolveClientIterations(650000, v2At800k), err => err.status === 409);
  assert.throws(() => resolveClientIterations(2500000, v2At800k), err => err.status === 409);
});

test("upgradeAuthHashSafely enforces compare-and-swap and read-after-write verification", async () => {
  const { upgradeAuthHashSafely } = require("../server");
  const originalFetch = global.fetch;
  try {
    let dbHash = "hash-old";
    const account = { id: "default", url: "https://example.turso.io", token: "tok" };

    // Simulate concurrent password rotation overwriting dbHash before upgrade-auth runs
    global.fetch = async (_url, opts) => {
      const body = JSON.parse(opts.body);
      const stmt = body.requests[0].stmt;
      if (stmt.sql.startsWith("UPDATE kasa_vault SET password_hash=? WHERE user_id=? AND password_hash=?")) {
        const [next, _uid, expected] = stmt.args.map(a => a.value);
        if (dbHash !== expected) {
          return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { affected_row_count: 0, rows: [] } } }] }; } };
        }
        dbHash = next;
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { affected_row_count: 1, rows: [] } } }] }; } };
      }
      if (stmt.sql.startsWith("SELECT password_hash FROM kasa_vault")) {
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { rows: [[{ type: "text", value: dbHash }]] } } }] }; } };
      }
      throw new Error("unexpected sql: " + stmt.sql);
    };

    const conflictResult = await upgradeAuthHashSafely(account, "hash-stale", "hash-v2-old-pw");
    assert.equal(conflictResult.conflict, true);
    assert.equal(dbHash, "hash-old");

    const okResult = await upgradeAuthHashSafely(account, "hash-old", "hash-v2-new");
    assert.equal(okResult.conflict, false);
    assert.equal(dbHash, "hash-v2-new");
  } finally {
    global.fetch = originalFetch;
  }
});

test("audit hardening invariants are wired in server.js and public/app.js", () => {
  const serverSrc = fs.readFileSync("server.js", "utf8");
  const appSrc = fs.readFileSync("public/app.js", "utf8");
  const indexSrc = fs.readFileSync("public/index.html", "utf8");

  const restoreRoute = serverSrc.slice(serverSrc.indexOf("/api/vault/history/restore"), serverSrc.indexOf("/api/vault/history/snapshot"));
  assert.match(restoreRoute, /checkVaultTransition\(current\.payload, historic\.payload/);
  assert.match(restoreRoute, /restored\.revision !== current\.revision \+ 1/);

  const recoverRoute = serverSrc.slice(serverSrc.indexOf("/api/account/recover"), serverSrc.indexOf("/api/devices"));
  assert.match(recoverRoute, /no such table:\\s\*kasa_passkeys/);
  assert.match(recoverRoute, /loadEffectiveFailure\(/);

  const clientRestore = appSrc.slice(appSrc.indexOf("async function restoreVaultHistory"), appSrc.indexOf("async function recoverAccount"));
  assert.match(clientRestore, /if \(syncing\)/);
  assert.match(clientRestore, /if \(snapshot\.pending\)/);
  assert.match(clientRestore, /recordSecurityState\(user\.id, snapshot, downgradeReasons\.length > 0\)/);

  assert.match(appSrc, /offline-copy-old-password/);
  assert.match(appSrc, /remote-vault-missing/);
  assert.match(appSrc, /function listLocalBackups\(/);
  assert.match(appSrc, /function downloadLocalBackup\(/);
  assert.match(appSrc, /const MAX_VAULT_PAYLOAD_LENGTH = 1500000;/);
  assert.match(appSrc, /vault\.Entries = previousEntries;/);
  assert.match(appSrc, /if \(!user \|\| !lastActivityAt \|\| criticalOp\) return false;/);
  assert.match(appSrc, /if \(newPassword === currentPassword\)/);
  assert.match(indexSrc, /id="localBackupsList"/);
});

test("second-pass zero-data-loss safeguards: Secret Key read-back, mutateVault rollback, category warning, empty-remote dedupe, forcePush 409 clear", async () => {
  const vm = require("node:vm");
  const appSrc = fs.readFileSync("public/app.js", "utf8");

  // 1. Secret Key enable/disable perform remote read-back verification on non-4xx failures
  const enableSk = appSrc.slice(appSrc.indexOf("async function enableSecretKeyProtection()"), appSrc.indexOf("async function disableSecretKeyProtection()"));
  const disableSk = appSrc.slice(appSrc.indexOf("async function disableSecretKeyProtection()"), appSrc.indexOf("async function deriveAuthKeyV2("));
  assert.match(enableSk, /api\("\/api\/vault"\)/);
  assert.match(disableSk, /api\("\/api\/vault"\)/);

  // 2. Category change away from login warns explicitly before clearing credentials
  assert.match(appSrc, /Kategori değişikliği uyarısı/);
  assert.match(appSrc, /alreadyArchived = existingBackups\.some/);

  // 3. mutateVault rolls back vault, currentId, and currentGroup when persistVault throws
  const mvStart = appSrc.indexOf("async function mutateVault(");
  const mvEnd = appSrc.indexOf("async function syncNow()");
  const mvSrc = appSrc.slice(mvStart, mvEnd);
  const toasts = [];
  const sandbox = {
    vault: { Entries: [{ Id: "keep", Title: "Bank" }], Groups: ["Kişisel"] },
    currentId: "keep",
    currentGroup: "Kişisel",
    renderGroups: () => {},
    renderEntries: () => {},
    toast: msg => toasts.push(msg),
    persistVault: async () => { throw new Error("1.5 MB limit"); }
  };
  vm.createContext(sandbox);
  vm.runInContext(mvSrc, sandbox);
  const ok = await sandbox.mutateVault(() => {
    sandbox.vault.Entries = [];
    sandbox.currentId = null;
    sandbox.currentGroup = "";
  });
  assert.equal(ok, false);
  assert.equal(sandbox.vault.Entries.length, 1);
  assert.equal(sandbox.vault.Entries[0].Id, "keep");
  assert.equal(sandbox.currentId, "keep");
  assert.equal(sandbox.currentGroup, "Kişisel");
  assert.match(toasts[0], /1\.5 MB limit/);

  // 4. syncNow clears forcePush on non-conflict 409 downgrade error so it does not spam every 30s
  const syncStart = appSrc.indexOf("async function syncNow()");
  const syncEnd = appSrc.indexOf("function startSyncLoop()");
  const syncSrc = appSrc.slice(syncStart, syncEnd);
  const store = new Map();
  const syncBox = {
    user: { id: "u1", username: "alper" },
    snapshot: { salt: "s1", payload: "weak", revision: 2, pending: true, forcePush: true },
    syncing: false,
    navigator: { onLine: true },
    checkIdleLock: () => false,
    logout: () => {},
    message: () => {},
    vaultKey: id => "vault:" + id,
    putLocal: async (k, v) => { store.set(k, v); },
    recordSecurityState: async () => {},
    detectSecurityDowngrade: async () => null,
    status: () => {},
    toast: () => {},
    showConflictPrompt: () => {},
    setTimeout: fn => fn(),
    api: async (_url, opts) => {
      if (!opts?.method) return { userId: "u1", vault: { salt: "s1", payload: "strong", revision: 2 } };
      const err = new Error("Downgrade blocked");
      err.status = 409;
      err.body = { error: "Downgrade blocked" };
      throw err;
    }
  };
  vm.createContext(syncBox);
  vm.runInContext(syncSrc, syncBox);
  await syncBox.syncNow();
  assert.equal(syncBox.snapshot.forcePush, undefined);
  assert.equal(store.get("vault:u1").forcePush, undefined);
});

test("third-pass hardening: strict Turso hostname rejects empty/malformed labels", () => {
  assert.equal(tursoEndpoint("https://db-1.region.turso.io"), "https://db-1.region.turso.io/v2/pipeline");
  assert.equal(tursoEndpoint("libsql://my-db.turso.io"), "https://my-db.turso.io/v2/pipeline");
  assert.throws(() => tursoEndpoint("https://.turso.io"));
  assert.throws(() => tursoEndpoint("https://db..turso.io"));
  assert.throws(() => tursoEndpoint("https://db_name.turso.io"));
});

test("third-pass hardening: verifyWebAuthnRegistration enforces P-256 EC and >=2048-bit RSA", () => {
  const crypto = require("node:crypto");
  const { verifyWebAuthnRegistration } = require("../lib/webauthn");
  const rpId = "kasa.example";
  const origin = "https://kasa.example";
  const challenge = crypto.randomBytes(32).toString("base64url");
  const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin, crossOrigin: false })).toString("base64url");
  const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
  const flagsAndCount = Buffer.from([0x01, 0x00, 0x00, 0x00, 0x01]);
  const authenticatorData = Buffer.concat([rpIdHash, flagsAndCount]).toString("base64url");
  const spki = pair => pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");

  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const secp256k1 = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const rsa1024 = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
  const rsa2048 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ed25519 = crypto.generateKeyPairSync("ed25519");

  assert.equal(verifyWebAuthnRegistration({ clientDataJSON, authenticatorData, publicKeySpki: spki(p256) }, { expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }).signCount, 1);
  assert.equal(verifyWebAuthnRegistration({ clientDataJSON, authenticatorData, publicKeySpki: spki(rsa2048) }, { expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }).signCount, 1);
  assert.throws(() => verifyWebAuthnRegistration({ clientDataJSON, authenticatorData, publicKeySpki: spki(secp256k1) }, { expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }), /prime256v1/);
  assert.throws(() => verifyWebAuthnRegistration({ clientDataJSON, authenticatorData, publicKeySpki: spki(rsa1024) }, { expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }), /2048/);
  assert.throws(() => verifyWebAuthnRegistration({ clientDataJSON, authenticatorData, publicKeySpki: spki(ed25519) }, { expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }), /Desteklenmeyen/);
});

test("third-pass hardening: listPasskeys fails closed on DB/network errors and allows only missing table", async () => {
  const { listPasskeys } = require("../server");
  const originalFetch = global.fetch;
  const account = { id: "default", url: "https://example.turso.io", token: "tok" };
  try {
    global.fetch = async () => ({
      ok: true,
      async json() { return { results: [{ type: "error", error: { message: "SQLite error: no such table: kasa_passkeys" } }] }; }
    });
    assert.deepEqual(await listPasskeys(account), []);

    global.fetch = async () => ({
      ok: true,
      async json() { return { results: [{ type: "error", error: { message: "SQLite error: disk I/O error" } }] }; }
    });
    await assert.rejects(() => listPasskeys(account), err => err.status === 502);

    global.fetch = async () => ({ ok: false, status: 503 });
    await assert.rejects(() => listPasskeys(account), err => err.status === 502);
  } finally {
    global.fetch = originalFetch;
  }
});

test("third-pass hardening: API routes reject non-object JSON bodies with 400", async t => {
  await new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", resolve);
    server.once("error", reject);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  for (const route of ["/api/auth/params", "/api/passkeys/login/options", "/api/account/recover"]) {
    for (const payload of ["null", "[]", "\"text\"", "123"]) {
      const res = await fetch(base + route, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: payload
      });
      assert.equal(res.status, 400, `${route} with ${payload} should return 400`);
    }
  }
});

test("third-pass hardening: passkey routes, UI auth wiring, and async SRI cache invariants", () => {
  const serverSrc = fs.readFileSync("server.js", "utf8");
  const appSrc = fs.readFileSync("public/app.js", "utf8");

  const regRoute = serverSrc.slice(serverSrc.indexOf("/api/passkeys/register/verify"), serverSrc.indexOf("/api/passkeys/delete"));
  assert.match(regRoute, /loadEffectiveFailure\(/);
  assert.match(regRoute, /verifyAuthCredential\(body, currentHash\)/);
  assert.match(regRoute, /recordActionFailure\(/);
  assert.match(regRoute, /clearActionFailure\(/);
  assert.match(regRoute, /existing\.length >= MAX_PASSKEYS_PER_USER/);
  assert.match(regRoute, /UNIQUE constraint/);
  assert.match(regRoute, /no such table:\\s\*kasa_passkeys/);
  assert.match(regRoute, /throw err;/);

  const delRoute = serverSrc.slice(serverSrc.indexOf("/api/passkeys/delete"), serverSrc.indexOf("/api/account/recover"));
  assert.match(delRoute, /loadEffectiveFailure\(/);
  assert.match(delRoute, /recordActionFailure\(/);
  assert.match(delRoute, /clearActionFailure\(/);

  const staticFn = serverSrc.slice(serverSrc.indexOf("function staticFile("), serverSrc.indexOf("const server = http.createServer"));
  assert.doesNotMatch(staticFn, /readFileSync/);
  assert.match(staticFn, /getAssetSriHash\("app\.js"\)/);
  assert.match(staticFn, /getAssetSriHash\("styles\.css"\)/);

  const regUi = appSrc.slice(appSrc.indexOf("async function registerPasskey()"), appSrc.indexOf("async function deletePasskey("));
  assert.match(regUi, /deviceAdminPassword/);
  assert.match(regUi, /prepareAuthFields\(user\.username, password\)/);
  assert.match(regUi, /\.\.\.authFields/);
});

test("fourth-pass hardening: canRestoreHistorySnapshot rejects empty string while keeping legacy null readable", () => {
  assert.equal(canRestoreHistorySnapshot({ passwordHash: "" }, "hash-a"), false);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: null }, "hash-a"), true);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: undefined }, "hash-a"), true);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: "hash-a" }, "hash-a"), true);
  assert.equal(canRestoreHistorySnapshot({ passwordHash: "hash-a" }, "hash-b"), false);
});

test("fourth-pass hardening: rotateVaultPassword verifies password_hash on read-back", async () => {
  const crypto = require("node:crypto");
  const { rotateVaultPassword } = require("../server");
  const originalFetch = global.fetch;
  const salt = crypto.randomBytes(16).toString("base64");
  const payload = Buffer.from(JSON.stringify({
    Version: 3,
    Cipher: "AES-256-GCM",
    Kdf: "PBKDF2-SHA256",
    KdfIterations: 650000,
    HasSecretKey: false,
    IV: crypto.randomBytes(12).toString("base64"),
    Ciphertext: crypto.randomBytes(32).toString("base64")
  })).toString("base64");
  const account = { id: "default", url: "https://example.turso.io", token: "tok" };
  try {
    global.fetch = async (_url, opts) => {
      const sqlText = JSON.parse(opts.body).requests[0].stmt.sql;
      if (sqlText.startsWith("SELECT vault_salt, payload, revision FROM kasa_vault")) {
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { rows: [[{ type: "text", value: salt }, { type: "text", value: payload }, { type: "integer", value: "1" }]] } } }] }; } };
      }
      if (sqlText.startsWith("SELECT password_hash FROM kasa_vault")) {
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { rows: [[{ type: "text", value: "old-hash" }]] } } }] }; } };
      }
      if (sqlText.startsWith("INSERT INTO kasa_vault_history") || sqlText.startsWith("DELETE FROM kasa_vault_history")) {
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { affected_row_count: 1, rows: [] } } }] }; } };
      }
      if (sqlText.startsWith("UPDATE kasa_vault SET vault_salt=?")) {
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { affected_row_count: 1, rows: [] } } }] }; } };
      }
      if (sqlText.startsWith("SELECT vault_salt, payload, revision, password_hash FROM kasa_vault")) {
        // Simulate password_hash failing to persist
        return { ok: true, async json() { return { results: [{ type: "ok", response: { result: { rows: [[{ type: "text", value: salt }, { type: "text", value: payload }, { type: "integer", value: "2" }, { type: "text", value: "wrong-hash" }]] } } }] }; } };
      }
      throw new Error("unexpected sql: " + sqlText);
    };
    await assert.rejects(
      () => rotateVaultPassword(account, { salt, payload, expectedRevision: 1 }, "expected-new-hash"),
      err => err.status === 502
    );
  } finally {
    global.fetch = originalFetch;
  }
});

test("fourth-pass hardening: syncNow refuses to overwrite empty remote when local revision > 0 or remoteEmptyGuard is set", async () => {
  const vm = require("node:vm");
  const appSrc = fs.readFileSync("public/app.js", "utf8");
  const syncSrc = appSrc.slice(appSrc.indexOf("async function syncNow()"), appSrc.indexOf("function startSyncLoop()"));

  async function runEmptyRemote(snapshot, remoteEmptyGuard) {
    let putCalled = false;
    const statuses = [];
    const sandbox = {
      user: { id: "u1", username: "alper" },
      snapshot: { ...snapshot },
      syncing: false,
      remoteEmptyGuard,
      navigator: { onLine: true },
      checkIdleLock: () => false,
      logout: () => {},
      message: () => {},
      vaultKey: id => "vault:" + id,
      putLocal: async () => {},
      deleteLocal: async () => {},
      secretKeyStorageName: u => "secret-key:" + u,
      recordSecurityState: async () => {},
      detectSecurityDowngrade: async () => null,
      status: (text, kind) => statuses.push({ text, kind }),
      toast: () => {},
      showConflictPrompt: () => {},
      setTimeout: fn => fn(),
      api: async (_url, opts) => {
        if (!opts?.method) return { userId: "u1", vault: null };
        if (opts.method === "PUT") { putCalled = true; return { conflict: false, current: { salt: "s1", payload: "p1", revision: 1 } }; }
        throw new Error("unexpected api call");
      }
    };
    vm.createContext(sandbox);
    vm.runInContext(syncSrc, sandbox);
    await sandbox.syncNow();
    return { putCalled, statuses };
  }

  const guardedRev = await runEmptyRemote({ salt: "s1", payload: "p1", revision: 5, pending: true }, false);
  assert.equal(guardedRev.putCalled, false);
  assert.equal(guardedRev.statuses[0].kind, "conflict");

  const guardedFlag = await runEmptyRemote({ salt: "s1", payload: "p1", revision: 0, pending: true }, true);
  assert.equal(guardedFlag.putCalled, false);
  assert.equal(guardedFlag.statuses[0].kind, "conflict");

  const freshInit = await runEmptyRemote({ salt: "s1", payload: "p1", revision: 0, pending: true }, false);
  assert.equal(freshInit.putCalled, true);
});

test("fourth-pass hardening: server and client invariants for bootstrap, authv2 downgrade block, history snapshot, Secret Key cleanup, and import guards", () => {
  const serverSrc = fs.readFileSync("server.js", "utf8");
  const appSrc = fs.readFileSync("public/app.js", "utf8");

  const bootRoute = serverSrc.slice(serverSrc.indexOf("/api/device/bootstrap"), serverSrc.indexOf("/api/device/pair"));
  assert.match(bootRoute, /:device-bootstrap:/);
  assert.match(bootRoute, /loadEffectiveFailure\(/);
  assert.match(bootRoute, /recordActionFailure\(/);
  assert.match(bootRoute, /clearActionFailure\(/);
  assert.match(bootRoute, /submitted\.length <= 64/);

  const pwRoute = serverSrc.slice(serverSrc.indexOf("/api/password/change"), serverSrc.indexOf("/api/password/upgrade-auth"));
  assert.match(pwRoute, /parsedCurrent\?\.mode === "v2" && !useV2/);
  assert.match(pwRoute, /sessionsRevoked/);

  const upgRoute = serverSrc.slice(serverSrc.indexOf("/api/password/upgrade-auth"), serverSrc.indexOf("/api/watchtower/pwned-range"));
  assert.match(upgRoute, /historyUpdated/);

  const snapRoute = serverSrc.slice(serverSrc.indexOf("/api/vault/history/snapshot"), serverSrc.indexOf("if (req.method === \"PUT\" && url.pathname === \"/api/vault\")"));
  assert.match(snapRoute, /Number\.isSafeInteger\(revision\) \|\| revision < 1/);

  const syncFn = appSrc.slice(appSrc.indexOf("async function syncNow()"), appSrc.indexOf("function startSyncLoop()"));
  assert.match(syncFn, /if \(!opened\.secretKey\) await deleteLocal\(secretKeyStorageName\(user\.username\)\);/);

  const impEnc = appSrc.slice(appSrc.indexOf("async function importEncryptedVault("), appSrc.indexOf("async function renderLocalBackups("));
  assert.match(impEnc, /file\.size > 2 \* 1024 \* 1024/);
  assert.match(impEnc, /detectSecurityDowngrade\(/);

  const impExt = appSrc.slice(appSrc.indexOf("async function importExternalVault("), appSrc.indexOf("async function emptyTrashNow("));
  assert.match(impExt, /file\.size > 5 \* 1024 \* 1024/);

  const chPw = appSrc.slice(appSrc.indexOf("async function changeMasterPassword("), appSrc.indexOf("async function doLogin("));
  assert.match(chPw, /sessionsRevoked/);

  const upgUi = appSrc.slice(appSrc.indexOf("async function upgradeToAuthV2()"), appSrc.indexOf("function status("));
  assert.match(upgUi, /res\.historyUpdated === false/);
});

test("10-iteration audit: HIBP proxy enforces streaming byte limit and content-length cap", async () => {
  const { fetchHibpRange } = require("../lib/hibp");
  await assert.rejects(
    () => fetchHibpRange("AAAAA", async () => ({
      ok: true,
      headers: { get: name => (name.toLowerCase() === "content-length" ? "300000" : null) },
      body: null,
      async text() { throw new Error("must not buffer body when Content-Length exceeds cap"); }
    })),
    err => err.status === 502
  );

  let chunksRead = 0;
  let canceled = false;
  const bigStream = new ReadableStream({
    pull(controller) {
      chunksRead++;
      controller.enqueue(new Uint8Array(100000));
    },
    cancel() {
      canceled = true;
    }
  }, { highWaterMark: 0 });
  await assert.rejects(
    () => fetchHibpRange("AAAAA", async () => ({
      ok: true,
      headers: { get: () => null },
      body: bigStream
    })),
    err => err.status === 502
  );
  assert.equal(canceled, true);
  assert.equal(chunksRead, 3);
});

test("10-iteration audit: deviceChallenges are capped per user and server/client/CLI invariants hold", () => {
  const vm = require("node:vm");
  const { issueDeviceChallenge, consumeDeviceChallenge } = require("../server");
  const issued = [];
  for (let i = 0; i < 70; i++) {
    issued.push(issueDeviceChallenge("cap-test-user", "A".repeat(32), "login"));
  }
  // Oldest 6 should have been evicted by MAX_DEVICE_CHALLENGES_PER_USER = 64
  assert.equal(consumeDeviceChallenge(issued[0].challengeId, "cap-test-user", "A".repeat(32), "login", "sig", {}), false);

  const serverSrc = fs.readFileSync("server.js", "utf8");
  const appSrc = fs.readFileSync("public/app.js", "utf8");
  const cliSrc = fs.readFileSync("create-user-hash.js", "utf8");

  assert.match(serverSrc, /try \{ url = new URL\(req\.url \|\| "\/", "http:\/\/localhost"\); \}/);
  assert.match(serverSrc, /if \(!SESSION_SECRET \|\| Buffer\.byteLength\(SESSION_SECRET, "utf8"\) < 32\) return null;/);
  assert.match(serverSrc, /while \(sessions\.size >= MAX_SESSIONS\) sessions\.delete\(sessions\.keys\(\)\.next\(\)\.value\);\s*sessions\.set\(sid, session\);/);
  assert.match(serverSrc, /deviceCount\(account\) >= MAX_DEVICES_PER_USER/);
  assert.match(serverSrc, /revokeSessionByFingerprint db-delete-failed/);
  assert.match(serverSrc, /\/api\/device\/revoke session-cleanup-failed/);
  assert.match(cliSrc, /password\.length > 1024/);

  const closeFn = appSrc.slice(appSrc.indexOf("function closeApp()"), appSrc.indexOf("async function localOfflineLogin("));
  assert.match(closeFn, /\$\("dynamicFields"\)\.replaceChildren\(\);/);
  assert.match(closeFn, /\$\("customFieldsEditor"\)\.replaceChildren\(\);/);

  const histFn = appSrc.slice(appSrc.indexOf("async function openEntryHistory("), appSrc.indexOf("async function restoreEntryVersion("));
  assert.match(histFn, /Object\.hasOwn\(ENTRY_TYPES, snap\.Type\)/);

  // Verify parseExternalImport rejects > 5000 items and clamps group length
  const impStart = appSrc.indexOf("function parseCsvRows(");
  const impEnd = appSrc.indexOf("function updateStrengthMeter(");
  const sandbox = { crypto: require("node:crypto").webcrypto };
  vm.createContext(sandbox);
  vm.runInContext(appSrc.slice(impStart, impEnd), sandbox);
  const manyItems = JSON.stringify({ items: Array.from({ length: 5001 }, (_, i) => ({ type: 1, name: "Item " + i, login: {} })) });
  assert.throws(() => sandbox.parseExternalImport("bw.json", manyItems), /5000/);
  const longGroup = JSON.stringify({ folders: [{ id: "f1", name: "G".repeat(200) }], items: [{ type: 1, name: "Site", folderId: "f1", login: { username: "u".repeat(500), password: "p" } }] });
  const parsed = sandbox.parseExternalImport("bw.json", longGroup);
  assert.equal(parsed[0].Group.length, 64);
  assert.equal(parsed[0].Username.length, 320);
});

test("100-point matrix fixes: stale trash uses mutateVault, TOTP copy catches errors, customFields cap aligned, HIBP cache cleared on password update", () => {
  const appSrc = fs.readFileSync("public/app.js", "utf8");
  const wtFn = appSrc.slice(appSrc.indexOf("function renderWatchtower()"), appSrc.indexOf("function renderEntries()"));
  assert.match(wtFn, /staleTrashEntries[\s\S]*?mutateVault\(/);

  const totpFn = appSrc.slice(appSrc.indexOf("function createTotpCard("), appSrc.indexOf("function showDetails("));
  assert.match(totpFn, /copyBtn\.onclick[\s\S]{0,400}try\s*\{\s*const res = await generateTotpCode/);

  const impCap = appSrc.match(/item\.fields\.filter[\s\S]*?\.slice\(0, (\d+)\)/)?.[1];
  const edCap = appSrc.slice(appSrc.indexOf("function readCustomFieldRows("), appSrc.indexOf("function readDynamicFieldValues(")).match(/\.slice\(0, (\d+)\)/)?.[1];
  assert.equal(impCap, "50");
  assert.equal(edCap, "50");

  const saveFn = appSrc.slice(appSrc.indexOf("async function saveEntry("), appSrc.indexOf("async function openSessionsManager("));
  assert.match(saveFn, /pwnedResults\.delete\(entry\.Id\)/);
});






