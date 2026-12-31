"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const test = require("node:test");
const { server, sessionFingerprint } = require("../server");

function loadFaz2Helpers() {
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

test("normalizeVault initializes Faz 2 category, fields, TOTP, and history defaults", () => {
  const { normalizeVault } = loadFaz2Helpers();
  const res = normalizeVault({ Entries: [{ Title: "Legacy", Username: "u", Password: "p" }], Groups: ["Kişisel"] });
  const entry = res.Entries[0];
  assert.equal(entry.Type, "login");
  assert.deepEqual(Object.assign({}, entry.Fields), {});
  assert.deepEqual(Array.from(entry.CustomFields), []);
  assert.equal(entry.Totp, "");
  assert.deepEqual(Array.from(entry.History), []);
});

test("generateTotpCode matches RFC 6238 SHA-1 test vector and parses otpauth URIs", async () => {
  const { generateTotpCode, parseTotpConfig } = loadFaz2Helpers();
  // RFC 6238 test secret "12345678901234567890" in Base32 at T=59s -> 94287082 (8 digits) / 287082 (6 digits)
  const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const rfc6 = await generateTotpCode(rfcSecret, 59 * 1000);
  assert.equal(rfc6.code, "287082");
  assert.equal(rfc6.remaining, 1);
  assert.equal(rfc6.period, 30);

  const uri = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30";
  const cfg = parseTotpConfig(uri);
  assert.equal(cfg.digits, 8);
  const rfc8 = await generateTotpCode(uri, 59 * 1000);
  assert.equal(rfc8.code, "94287082");
});

test("parseExpiryDate supports card MM/YY and ISO YYYY-MM / YYYY-MM-DD formats", () => {
  const { parseExpiryDate } = loadFaz2Helpers();
  assert.equal(parseExpiryDate("02/27").toISOString().slice(0, 10), "2027-02-28");
  assert.equal(parseExpiryDate("2028-04").toISOString().slice(0, 10), "2028-04-30");
  assert.equal(parseExpiryDate("2029-12-15").toISOString().slice(0, 10), "2029-12-15");
  assert.equal(parseExpiryDate("13/28"), null);
  assert.equal(parseExpiryDate("invalid"), null);
});

test("analyzeWatchtower detects weak, reused, http, missing 2FA, expiring, and duplicate active entries", () => {
  const { analyzeWatchtower } = loadFaz2Helpers();
  const now = Date.parse("2026-12-31T12:00:00Z");
  const report = analyzeWatchtower([
    { Id: "1", Type: "login", Title: "Site A", Username: "a", Password: "123", Url: "http://a.example", Totp: "" },
    { Id: "2", Type: "login", Title: "Site B", Username: "b", Password: "123", Url: "https://b.example", Totp: "" },
    { Id: "3", Type: "login", Title: "Site B", Username: "b", Password: "Strong#99!Password$Xk", Url: "https://b.example", Totp: "JBSWY3DPEHPK3PXP" },
    { Id: "4", Type: "card", Title: "Card", Fields: { expiry: "2027-01-15" } },
    { Id: "5", Type: "login", Title: "Archived", Password: "123", Archived: true },
    { Id: "6", Type: "login", Title: "Deleted", Password: "123", DeletedAt: "2026-12-30T00:00:00Z" }
  ], now);
  assert.equal(report.totalEntries, 4);
  assert.equal(report.weak.length, 2);
  assert.equal(report.reusedGroups.length, 1);
  assert.equal(report.unsecured.length, 1);
  assert.equal(report.missingTotp.length, 2);
  assert.equal(report.expiring.length, 1);
  assert.equal(report.duplicates.length, 1);
  assert.ok(report.score < 100 && report.score >= 0);
});

test("pushEntryHistory records changes, skips identical edits, and caps at 10 versions", () => {
  const { pushEntryHistory } = loadFaz2Helpers();
  const base = {
    Id: "1", Type: "login", Title: "Mail", Username: "a", Password: "old",
    Url: "https://mail.example", Totp: "", Group: "Kişisel", Tags: [], Fields: {}, CustomFields: [], Notes: "", History: []
  };
  assert.equal(pushEntryHistory(base, { ...base }).length, 0);
  let current = base;
  for (let i = 1; i <= 12; i++) {
    const next = { ...current, Password: "pw-" + i };
    next.History = pushEntryHistory(current, next);
    current = next;
  }
  assert.equal(current.History.length, 10);
  assert.equal(current.History[0].Password, "pw-11");
});

test("parseExternalImport handles Bitwarden JSON and quoted CSV exports", () => {
  const { parseExternalImport } = loadFaz2Helpers();
  const bw = JSON.stringify({
    folders: [{ id: "f1", name: "İş" }],
    items: [
      {
        type: 1, name: "GitHub", folderId: "f1", favorite: true, notes: "work",
        login: { username: "dev", password: "secret", uris: [{ uri: "https://github.com" }], totp: "JBSWY3DPEHPK3PXP" },
        fields: [{ name: "Token", value: "abc", type: 1 }]
      },
      {
        type: 3, name: "Şirket Kartı",
        card: { cardholderName: "Ali", number: "4111", expMonth: "5", expYear: "2028", code: "123" }
      }
    ]
  });
  const bwItems = parseExternalImport("bitwarden.json", bw, "Kişisel");
  assert.equal(bwItems.length, 2);
  assert.equal(bwItems[0].Group, "İş");
  assert.equal(bwItems[0].Totp, "JBSWY3DPEHPK3PXP");
  assert.equal(bwItems[0].CustomFields[0].secret, true);
  assert.equal(bwItems[1].Type, "card");
  assert.equal(bwItems[1].Fields.expiry, "05/28");

  const csv = "name,url,username,password,notes\n\"Bank, TR\",https://bank.example,u1,p1,\"line1\nline2\"";
  const csvItems = parseExternalImport("export.csv", csv, "Kişisel");
  assert.equal(csvItems.length, 1);
  assert.equal(csvItems[0].Title, "Bank, TR");
  assert.equal(csvItems[0].Notes, "line1\nline2");
});

test("sessionFingerprint produces stable non-reversible 24-char hex fingerprints", () => {
  const a = sessionFingerprint("raw-session-token-1");
  const b = sessionFingerprint("raw-session-token-2");
  assert.match(a, /^[a-f0-9]{24}$/);
  assert.equal(a, sessionFingerprint("raw-session-token-1"));
  assert.notEqual(a, b);
  assert.equal(a.includes("raw-session"), false);
});

test("new sessions and audit endpoints require authentication and Origin check", async t => {
  await new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", resolve);
    server.once("error", reject);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(base + "/api/sessions")).status, 401);
  assert.equal((await fetch(base + "/api/audit")).status, 401);
  assert.equal((await fetch(base + "/api/sessions/revoke", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })).status, 403);
  assert.equal((await fetch(base + "/api/sessions/revoke", { method: "POST", headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" }, body: "{}" })).status, 401);
});
