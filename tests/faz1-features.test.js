"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const test = require("node:test");

function loadAppHelpers() {
  const source = fs.readFileSync("public/app.js", "utf8");
  const start = source.indexOf("const VALID_ENTRY_TYPES =");
  const normalizeEnd = source.indexOf("function isLegacyPayload(");
  const helpersStart = source.indexOf("const PASSPHRASE_WORDS = [");
  const helpersEnd = source.indexOf("function updateStrengthMeter(");
  const snippet = source.slice(start, normalizeEnd) + "\n" + source.slice(helpersStart, helpersEnd);
  const sandbox = {
    URL,
    crypto: require("node:crypto").webcrypto
  };
  vm.createContext(sandbox);
  vm.runInContext(snippet, sandbox);
  return sandbox;
}

test("normalizeVault preserves backward compatibility and initializes optional Faz 1 fields", () => {
  const { normalizeVault } = loadAppHelpers();
  const normalized = normalizeVault({
    Entries: [{ Title: "GitHub", Username: "alice", Password: "secret", Favorite: 1 }],
    Groups: ["Kişisel"]
  });
  const entry = normalized.Entries[0];
  assert.ok(entry.Id);
  assert.equal(entry.Group, "Kişisel");
  assert.equal(entry.Favorite, true);
  assert.equal(entry.Archived, false);
  assert.equal(entry.DeletedAt, null);
  assert.deepEqual(Array.from(entry.Tags), []);
  assert.equal(entry.CreatedAt, null);
  assert.equal(entry.UpdatedAt, null);
  assert.equal(entry.PasswordChangedAt, null);
});

test("parseTags deduplicates case-insensitively and caps tag count", () => {
  const { parseTags } = loadAppHelpers();
  assert.deepEqual(Array.from(parseTags("iş, İş, banka, , 2FA ")), ["iş", "banka", "2FA"]);
  assert.equal(parseTags(Array.from({ length: 20 }, (_, i) => `t${i}`).join(",")).length, 12);
});

test("isSafeExternalUrl permits only http and https protocols", () => {
  const { isSafeExternalUrl } = loadAppHelpers();
  assert.equal(isSafeExternalUrl("https://example.com/login"), "https://example.com/login");
  assert.equal(isSafeExternalUrl("http://localhost:3000"), "http://localhost:3000/");
  assert.equal(isSafeExternalUrl("javascript:alert(1)"), null);
  assert.equal(isSafeExternalUrl("data:text/html,hi"), null);
  assert.equal(isSafeExternalUrl("not a url"), null);
});

test("matchesSearchQuery searches notes, tags, and quoted exact phrases", () => {
  const { matchesSearchQuery } = loadAppHelpers();
  const entry = {
    Title: "Banka Girişi",
    Username: "alice@example.com",
    Url: "https://bank.example",
    Group: "Finans",
    Notes: "Kurtarma kodu kasa defterinde",
    Tags: ["onemli", "2fa"]
  };
  assert.equal(matchesSearchQuery(entry, "defterinde"), true);
  assert.equal(matchesSearchQuery(entry, "2fa"), true);
  assert.equal(matchesSearchQuery(entry, "\"kurtarma kodu\""), true);
  assert.equal(matchesSearchQuery(entry, "\"kodu kurtarma\""), false);
  assert.equal(matchesSearchQuery(entry, "finans banka"), true);
  assert.equal(matchesSearchQuery(entry, "bulunamayan"), false);
});

test("sortEntries orders by favorites, title, or updated timestamp", () => {
  const { sortEntries } = loadAppHelpers();
  const rows = [
    { Title: "Zebra", Favorite: false, UpdatedAt: "2026-12-02T00:00:00Z" },
    { Title: "Alfa", Favorite: true, UpdatedAt: "2026-12-01T00:00:00Z" },
    { Title: "Beta", Favorite: false, UpdatedAt: "2026-12-03T00:00:00Z" }
  ];
  assert.deepEqual(Array.from(sortEntries(rows, "favorites"), r => r.Title), ["Alfa", "Beta", "Zebra"]);
  assert.deepEqual(Array.from(sortEntries(rows, "title"), r => r.Title), ["Alfa", "Beta", "Zebra"]);
  assert.deepEqual(Array.from(sortEntries(rows, "updated"), r => r.Title), ["Beta", "Zebra", "Alfa"]);
});

test("estimatePasswordStrength distinguishes weak and strong passwords", () => {
  const { estimatePasswordStrength } = loadAppHelpers();
  assert.equal(estimatePasswordStrength("").level, "weak");
  assert.equal(estimatePasswordStrength("12345").level, "weak");
  assert.equal(estimatePasswordStrength("Tr0ub4dor&3!Zk9#Qw7@").level, "strong");
});

test("Service Worker caches versioned shell assets by normalized pathname", () => {
  const sw = fs.readFileSync("public/sw.js", "utf8");
  const index = fs.readFileSync("public/index.html", "utf8");
  assert.match(sw, /kasa-shell-v18/);
  assert.match(sw, /function cacheKeyFor\(pathname\)/);
  assert.doesNotMatch(sw, /\|\|\s*url\.search/);
  assert.match(index, /<script src="\/app\.js\?v=20261231-8"/);
  assert.match(index, /href="\/styles\.css\?v=20261231-8"/);
});

test("app.js avoids unsafe innerHTML and keeps reveal/large-type/archive/trash controls", () => {
  const app = fs.readFileSync("public/app.js", "utf8");
  assert.doesNotMatch(app, /\.innerHTML\s*=/);
  assert.match(app, /function openLargeType\(/);
  assert.match(app, /function generatePassphrase\(/);
  assert.match(app, /function emptyTrashNow\(/);
  assert.match(app, /navigator\.permissions\?\.query/);
  assert.match(app, /copySecret\(\$\("generatedPassword"\)\.value/);
});
