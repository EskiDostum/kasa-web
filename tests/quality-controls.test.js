"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const { DatabaseSync } = require("node:sqlite");
const { validateRuntimeConfig, securityHeaders, cookieFlags } = require("../server");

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
  assert.equal(headers["Cross-Origin-Resource-Policy"], "same-origin");
  assert.match(headers["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.match(headers["Permissions-Policy"], /camera=\(\)/);
});

test("session cookie includes HttpOnly, SameSite Strict, and Max-Age attributes", () => {
  const flags = cookieFlags(8000);
  assert.match(flags, /HttpOnly/);
  assert.match(flags, /SameSite=Strict/);
  assert.match(flags, /Max-Age=8/);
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
