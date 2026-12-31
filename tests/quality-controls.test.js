"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const { DatabaseSync } = require("node:sqlite");
const { validateRuntimeConfig, securityHeaders, cookieFlags, SESSION_IDLE_MINUTES, SESSION_MAX_MINUTES, SESSION_MS, ABSOLUTE_SESSION_MS } = require("../server");

test("fresh schema includes vault, history, sessions, failures, and recovery tables", () => {
  const db = new DatabaseSync(":memory:");
  db.exec(fs.readFileSync("security-schema.sql", "utf8"));
  const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => row.name));
  for (const table of ["kasa_vault", "kasa_vault_history", "kasa_devices", "kasa_sessions", "kasa_login_failures", "kasa_account_recovery"]) assert.equal(tables.has(table), true);
});

test("existing vault schema migration adds password and resilience support", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE kasa_vault (user_id TEXT PRIMARY KEY NOT NULL, vault_salt TEXT NOT NULL, payload TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision >= 1))");
  db.exec(fs.readFileSync("resilience-migration.sql", "utf8"));
  const columns = db.prepare("PRAGMA table_info(kasa_vault)").all().map(row => row.name);
  assert.equal(columns.includes("password_hash"), true);
  const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => row.name));
  for (const table of ["kasa_vault_history", "kasa_sessions", "kasa_login_failures", "kasa_account_recovery"]) assert.equal(tables.has(table), true);
});

test("security headers block framing, content sniffing, and cross-origin embedding", () => {
  const headers = securityHeaders();
  assert.equal(headers["X-Content-Type-Options"], "nosniff");
  assert.equal(headers["X-Frame-Options"], "DENY");
  assert.equal(headers["Referrer-Policy"], "no-referrer");
  assert.equal(headers["Cross-Origin-Opener-Policy"], "same-origin");
  assert.equal(headers["Cross-Origin-Resource-Policy"], "same-origin");
  assert.equal(headers["Cross-Origin-Embedder-Policy"], "require-corp");
  assert.match(headers["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.match(headers["Content-Security-Policy"], /connect-src 'self'/);
  assert.match(headers["Permissions-Policy"], /camera=\(\)/);
});

test("session cookie includes HttpOnly, SameSite Strict, Path=/, no Domain, and Max-Age/Expires", () => {
  const flags = cookieFlags(8000);
  assert.match(flags, /Path=\//);
  assert.match(flags, /HttpOnly/);
  assert.match(flags, /SameSite=Strict/);
  assert.match(flags, /Max-Age=8/);
  assert.doesNotMatch(flags, /Domain=/i);

  const cleared = cookieFlags(0);
  assert.match(cleared, /Max-Age=0/);
  assert.match(cleared, /Expires=Thu, 01 Jan 1970 00:00:00 GMT/);
});

test("default idle timeout is 15 minutes on both client and server and api() blocks external URLs", () => {
  assert.equal(SESSION_IDLE_MINUTES, 15);
  assert.equal(SESSION_MS, 15 * 60 * 1000);
  assert.ok(SESSION_MAX_MINUTES >= SESSION_IDLE_MINUTES);
  assert.equal(ABSOLUTE_SESSION_MS, SESSION_MAX_MINUTES * 60 * 1000);

  const app = fs.readFileSync("public/app.js", "utf8");
  const server = fs.readFileSync("server.js", "utf8");
  assert.match(app, /const DEFAULT_IDLE_MINUTES = 15;/);
  assert.match(app, /!url\.startsWith\("\/api\/"\)\s*\|\|\s*url\.startsWith\("\/\/"\)/);
  assert.match(app, /credentials: "same-origin"/);
  assert.match(app, /active: isActive/);
  assert.match(server, /"Cache-Control": "no-store, private"/);
  assert.match(server, /"Pragma": "no-cache"/);
  assert.match(server, /"Vary": "Origin, Cookie"/);
  assert.match(server, /const pingAuth = await authorized\(req, \{ touch: isActive \}\);/);
  assert.match(server, /DELETE FROM kasa_sessions WHERE sid=\?/);
});

test("production runtime rejects a weak or placeholder session secret", () => {
  const originalNodeEnv = process.env.NODE_ENV;
  const originalSecret = process.env.SESSION_SECRET;
  try {
    process.env.NODE_ENV = "production";
    process.env.SESSION_SECRET = "replace-with-at-least-32-random-bytes";
    assert.throws(() => validateRuntimeConfig(), /APP_ORIGIN HTTPS|SESSION_SECRET/);
  } finally {
    process.env.NODE_ENV = originalNodeEnv;
    process.env.SESSION_SECRET = originalSecret;
  }
});
