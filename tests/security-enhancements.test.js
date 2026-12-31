"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const test = require("node:test");
const { DatabaseSync } = require("node:sqlite");
const {
  parsePasswordHash,
  createPasswordHash,
  createAuthV2Hash,
  verifyAuthKeyV2,
  verifyAuthCredential,
  fetchHibpRange,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion,
  issuePasskeyChallenge,
  consumePasskeyChallenge
} = require("../server");

test("auth-v2 hash is self-describing, rejects raw password fallback, and preserves legacy hashes", async () => {
  const authSalt = crypto.randomBytes(16).toString("base64");
  const authKey = crypto.randomBytes(32).toString("base64");
  const v2Hash = await createAuthV2Hash(authSalt, authKey, 600000);
  const parsed = parsePasswordHash(v2Hash);
  assert.equal(parsed.mode, "v2");
  assert.equal(parsed.authSalt, authSalt);
  assert.equal(parsed.clientIterations, 600000);

  assert.equal(await verifyAuthKeyV2(authKey, v2Hash), true);
  assert.equal(await verifyAuthKeyV2(crypto.randomBytes(32).toString("base64"), v2Hash), false);
  // Fail-closed: raw password must NEVER authenticate an auth-v2 account
  assert.equal(await verifyAuthCredential({ password: "my-master-password" }, v2Hash), false);
  assert.equal(await verifyAuthCredential({ authKey }, v2Hash), true);

  const legacyHash = await createPasswordHash("legacy-master-password");
  assert.equal(parsePasswordHash(legacyHash).mode, "legacy");
  assert.equal(await verifyAuthCredential({ password: "legacy-master-password" }, legacyHash), true);
  assert.equal(await verifyAuthCredential({ password: "wrong" }, legacyHash), false);
});

test("HIBP k-anonymity proxy validates 5-hex prefix, sends Add-Padding, and sanitizes suffixes", async () => {
  await assert.rejects(() => fetchHibpRange("1234"), /5 hex/);
  await assert.rejects(() => fetchHibpRange("ZZZZZ"), /5 hex/);
  await assert.rejects(() => fetchHibpRange("123456"), /5 hex/);

  let seenUrl = "";
  let seenHeaders = null;
  let seenRedirect = "";
  const goodSuffix = "A".repeat(35) + ":42";
  const result = await fetchHibpRange("21bd1", async (url, opts) => {
    seenUrl = url;
    seenHeaders = opts.headers;
    seenRedirect = opts.redirect;
    return {
      ok: true,
      async text() { return `${goodSuffix}\nINVALID:LINE\n${"B".repeat(35)}:0\n`; }
    };
  });
  assert.equal(seenUrl, "https://api.pwnedpasswords.com/range/21BD1");
  assert.equal(seenHeaders["Add-Padding"], "true");
  assert.equal(seenRedirect, "error");
  assert.equal(result.prefix, "21BD1");
  assert.equal(result.suffixes, `${goodSuffix}\n${"B".repeat(35)}:0`);
});

test("WebAuthn registration and assertion verify origin, rpIdHash, challenge, UP flag, signature, and signCount", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spkiB64u = publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const rpId = "localhost";
  const origin = "http://localhost:8787";

  const makeAuthData = (rp, flags, count) => {
    const hash = crypto.createHash("sha256").update(rp).digest();
    const rest = Buffer.alloc(5);
    rest[0] = flags;
    rest.writeUInt32BE(count, 1);
    return Buffer.concat([hash, rest]);
  };

  const regChallenge = issuePasskeyChallenge("alper", "register");
  const regClient = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: regChallenge.challenge, origin })).toString("base64url");
  const regAuth = makeAuthData(rpId, 0x05, 0).toString("base64url");
  const consumedReg = consumePasskeyChallenge(regChallenge.challengeId, "alper", "register");
  assert.equal(consumedReg, regChallenge.challenge);
  // Single-use check
  assert.equal(consumePasskeyChallenge(regChallenge.challengeId, "alper", "register"), null);

  const regResult = verifyWebAuthnRegistration(
    { clientDataJSON: regClient, authenticatorData: regAuth, publicKeySpki: spkiB64u },
    { expectedChallenge: consumedReg, expectedOrigin: origin, expectedRpId: rpId }
  );
  assert.equal(regResult.publicKeySpki, spkiB64u);
  assert.equal(regResult.signCount, 0);

  // Wrong origin rejected
  assert.throws(() => verifyWebAuthnRegistration(
    { clientDataJSON: regClient, authenticatorData: regAuth, publicKeySpki: spkiB64u },
    { expectedChallenge: consumedReg, expectedOrigin: "https://evil.example", expectedRpId: rpId }
  ));

  // Valid assertion with incremented signCount
  const loginChallenge = issuePasskeyChallenge("alper", "login");
  const clientBuf = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: loginChallenge.challenge, origin }));
  const authBuf = makeAuthData(rpId, 0x05, 5);
  const sig = crypto.sign("sha256", Buffer.concat([authBuf, crypto.createHash("sha256").update(clientBuf).digest()]), privateKey);

  const okAssertion = verifyWebAuthnAssertion(
    { clientDataJSON: clientBuf.toString("base64url"), authenticatorData: authBuf.toString("base64url"), signature: sig.toString("base64url") },
    { publicKeySpki: spkiB64u, storedSignCount: 2, expectedChallenge: loginChallenge.challenge, expectedOrigin: origin, expectedRpId: rpId }
  );
  assert.equal(okAssertion.signCount, 5);

  // Replayed / lower signCount rejected (clone detection)
  assert.throws(() => verifyWebAuthnAssertion(
    { clientDataJSON: clientBuf.toString("base64url"), authenticatorData: authBuf.toString("base64url"), signature: sig.toString("base64url") },
    { publicKeySpki: spkiB64u, storedSignCount: 5, expectedChallenge: loginChallenge.challenge, expectedOrigin: origin, expectedRpId: rpId }
  ), /sayaç/);

  // Missing UP flag rejected
  const noUpAuth = makeAuthData(rpId, 0x00, 9);
  const noUpSig = crypto.sign("sha256", Buffer.concat([noUpAuth, crypto.createHash("sha256").update(clientBuf).digest()]), privateKey);
  assert.throws(() => verifyWebAuthnAssertion(
    { clientDataJSON: clientBuf.toString("base64url"), authenticatorData: noUpAuth.toString("base64url"), signature: noUpSig.toString("base64url") },
    { publicKeySpki: spkiB64u, storedSignCount: 0, expectedChallenge: loginChallenge.challenge, expectedOrigin: origin, expectedRpId: rpId }
  ), /UP/);

  // Tampered signature rejected
  const badSig = Buffer.from(sig);
  badSig[badSig.length - 1] ^= 0xff;
  assert.throws(() => verifyWebAuthnAssertion(
    { clientDataJSON: clientBuf.toString("base64url"), authenticatorData: authBuf.toString("base64url"), signature: badSig.toString("base64url") },
    { publicKeySpki: spkiB64u, storedSignCount: 2, expectedChallenge: loginChallenge.challenge, expectedOrigin: origin, expectedRpId: rpId }
  ), /imza/);
});

test("security-schema.sql and passkey-migration.sql both define kasa_passkeys", () => {
  const fresh = new DatabaseSync(":memory:");
  fresh.exec(fs.readFileSync("security-schema.sql", "utf8"));
  assert.ok(fresh.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='kasa_passkeys'").get());

  const migrated = new DatabaseSync(":memory:");
  migrated.exec(fs.readFileSync("passkey-migration.sql", "utf8"));
  assert.ok(migrated.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='kasa_passkeys'").get());
});

test("app.js wires Auth v2, Master Password Re-prompt, opt-in HIBP, and Passkey UI without unsafe innerHTML", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  const index = fs.readFileSync("public/index.html", "utf8");
  assert.doesNotMatch(app, /\.innerHTML\s*=/);
  assert.match(index, /connect-src 'self'/);
  assert.match(app, /deriveAuthKeyV2\(/);
  assert.match(app, /ensureReprompt\(/);
  assert.match(app, /checkPwnedPasswords\(/);
  assert.match(app, /registerPasskey\(/);
  assert.match(app, /requestPasskeyAssertion\(/);
});

test("hardening fixes: Passkey blocks offline fallback, TOTP/history/trash enforce reprompt, no native confirm/prompt", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  const server = fs.readFileSync("server.js", "utf8");
  assert.doesNotMatch(app, /\b(confirm|prompt)\(/);
  assert.match(app, /err\.code = "PASSKEY_REQUIRED"/);
  assert.match(app, /err\.code = "PASSKEY_FAILED"/);
  assert.match(app, /e\.code === "PASSKEY_REQUIRED" \|\| e\.code === "PASSKEY_FAILED"/);
  assert.match(app, /createTotpCard\(entry\.Totp, entry\)/);
  assert.match(app, /ensureReprompt\(entry, "sürüm geçmişi"\)/);
  assert.match(app, /ensureReprompt\(flagged, "çöp kutusunu kalıcı boşaltma"\)/);
  assert.match(app, /staleTrashEntries\(\)/);
  assert.match(app, /needsVerifierRefresh/);
  assert.match(server, /rowUserId !== account\.id \|\| rowUsername !== accountName/);
  assert.match(server, /MAX_SESSIONS_PER_USER/);
  assert.match(server, /MAX_PASSKEY_CHALLENGES_PER_USER/);
  assert.match(server, /authTag: authHashTag\(/);
});

test("lib modules, PWA SVG icons, manifest, and create-user-hash --v2 are properly wired", async () => {
  const { deriveClientAuthKeyV2, authHashTag } = require("../lib/auth-hash");
  const salt = crypto.randomBytes(16).toString("base64");
  const k1 = deriveClientAuthKeyV2("test-password-123", salt, 310000);
  const k2 = deriveClientAuthKeyV2("test-password-123", salt, 310000);
  assert.equal(k1, k2);
  assert.equal(Buffer.from(k1, "base64").length, 32);
  assert.equal(authHashTag("sample").length, 16);

  const manifest = JSON.parse(fs.readFileSync("public/manifest.webmanifest", "utf8"));
  assert.equal(manifest.icons.length, 2);
  assert.ok(fs.existsSync("public/icons/icon-192.svg"));
  assert.ok(fs.existsSync("public/icons/icon-512.svg"));
  const sw = fs.readFileSync("public/sw.js", "utf8");
  assert.match(sw, /icon-192\.svg/);
  assert.match(sw, /icon-512\.svg/);

  const hashScript = fs.readFileSync("create-user-hash.js", "utf8");
  assert.match(hashScript, /--v2/);
  assert.match(hashScript, /createAuthV2Hash/);
});

test("optional AUTH_PEPPER ($p1) protects new hashes, fails closed without pepper, and keeps unpeppered 600k hashes valid", async () => {
  const { KDF_ITERATIONS, MIN_LEGACY_KDF_ITERATIONS, createPasswordHash: makeLegacy, createAuthV2Hash: makeV2, verifyAuthCredential: verifyCred, parsePasswordHash: parseHash } = require("../lib/auth-hash");
  assert.equal(MIN_LEGACY_KDF_ITERATIONS, 600000);
  assert.equal(KDF_ITERATIONS, 650000);

  const pepper = "test-server-pepper-value-32bytes";
  const wrongPepper = "wrong-pepper-value-32bytes-0000";

  // Legacy unpeppered 600k hash must stay readable even when AUTH_PEPPER is provided
  const salt600 = crypto.randomBytes(16);
  const digest600 = crypto.pbkdf2Sync("old-pass-123", salt600, 600000, 32, "sha256");
  const unpeppered600 = `pbkdf2-sha256$600000$${salt600.toString("base64")}$${digest600.toString("base64")}`;
  assert.equal(parseHash(unpeppered600).peppered, false);
  assert.equal(await verifyCred({ password: "old-pass-123" }, unpeppered600, pepper), true);

  // Peppered legacy hash ($p1) uses 650k iterations and fails closed when pepper is missing or wrong
  const pLegacy = await makeLegacy("peppered-master-123", pepper);
  assert.ok(pLegacy.endsWith("$p1"));
  assert.equal(parseHash(pLegacy).iterations, 650000);
  assert.equal(parseHash(pLegacy).peppered, true);
  assert.equal(await verifyCred({ password: "peppered-master-123" }, pLegacy, pepper), true);
  assert.equal(await verifyCred({ password: "peppered-master-123" }, pLegacy, ""), false);
  assert.equal(await verifyCred({ password: "peppered-master-123" }, pLegacy, wrongPepper), false);

  // Peppered authv2 hash ($p1)
  const authSalt = crypto.randomBytes(16).toString("base64");
  const authKey = crypto.randomBytes(32).toString("base64");
  const pV2 = await makeV2(authSalt, authKey, 650000, pepper);
  assert.ok(pV2.endsWith("$p1"));
  assert.equal(parseHash(pV2).peppered, true);
  assert.equal(await verifyCred({ authKey }, pV2, pepper), true);
  assert.equal(await verifyCred({ authKey }, pV2, ""), false);
  assert.equal(await verifyCred({ authKey }, pV2, wrongPepper), false);
});

test("SRI helper injects sha384 integrity into styles.css and deferred app.js, and client/docs wire Paket A", () => {
  const { computeSriHash, injectSriIntoHtml } = require("../server");
  const stylesHash = computeSriHash(Buffer.from("body{}"));
  const appHash = computeSriHash(Buffer.from("console.log(1);"));
  const sampleHtml = '<link rel="stylesheet" href="/styles.css?v=1"><script src="/app.js?v=1" defer></script>';
  const injected = injectSriIntoHtml(sampleHtml, { styles: stylesHash, app: appHash });
  assert.match(injected, new RegExp(`href="/styles\\.css\\?v=1" integrity="${stylesHash.replace(/[+]/g, "\\+")}" crossorigin="anonymous"`));
  assert.match(injected, new RegExp(`src="/app\\.js\\?v=1" integrity="${appHash.replace(/[+]/g, "\\+")}" crossorigin="anonymous" defer`));

  const app = fs.readFileSync("public/app.js", "utf8");
  assert.match(app, /const ITERATIONS = 650000;/);
  assert.match(app, /allowDisableSecretKey: true/);
  assert.match(app, /function detectSecurityDowngrade\(/);
  assert.match(app, /function recordSecurityState\(/);
  assert.match(app, /updateRecoveryAlertBanner\(/);
  assert.match(app, /dismissRecoveryAlert/);

  assert.ok(fs.existsSync("docs/password-manager-security-guide.md"));
  const agents = fs.readFileSync("AGENTS.md", "utf8");
  assert.match(agents, /password-manager-security-guide\.md/);
});

