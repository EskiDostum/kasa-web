"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { server } = require("../server");

async function startServer(t) {
  await new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", resolve);
    server.once("error", reject);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  return `http://127.0.0.1:${server.address().port}`;
}

test("health endpoint is available and does not cache", async t => {
  const base = await startServer(t);
  const response = await fetch(base + "/api/health");
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true });
  assert.equal(response.headers.get("cache-control"), "no-store, private");
  assert.equal(response.headers.get("pragma"), "no-cache");
  assert.equal(response.headers.get("vary"), "Origin, Cookie");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
});

test("static shell has CSP, no-cache behavior, and matching dynamic SRI hashes", async t => {
  const crypto = require("node:crypto");
  const base = await startServer(t);
  const index = await fetch(base + "/");
  assert.equal(index.status, 200);
  assert.match(index.headers.get("content-security-policy"), /default-src 'self'/);
  assert.match(index.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal(index.headers.get("referrer-policy"), "no-referrer");
  assert.equal(index.headers.get("cache-control"), "no-cache");
  const html = await index.text();
  assert.match(html, /<script src="\/app\.js/);

  const appRes = await fetch(base + "/app.js");
  const stylesRes = await fetch(base + "/styles.css");
  assert.equal(appRes.headers.get("cache-control"), "no-cache");
  assert.equal(stylesRes.headers.get("cache-control"), "no-cache");
  const expectedAppSri = "sha384-" + crypto.createHash("sha384").update(Buffer.from(await appRes.arrayBuffer())).digest("base64");
  const expectedStylesSri = "sha384-" + crypto.createHash("sha384").update(Buffer.from(await stylesRes.arrayBuffer())).digest("base64");
  assert.ok(html.includes(`integrity="${expectedAppSri}" crossorigin="anonymous" defer`), "app.js SRI must match live bytes");
  assert.ok(html.includes(`integrity="${expectedStylesSri}" crossorigin="anonymous"`), "styles.css SRI must match live bytes");
});

test("mutating API rejects missing and foreign Origin", async t => {
  const base = await startServer(t);
  for (const origin of [undefined, "https://evil.example"]) {
    const headers = { "Content-Type": "application/json" };
    if (origin) headers.Origin = origin;
    const response = await fetch(base + "/api/logout", { method: "POST", headers, body: "{}" });
    assert.equal(response.status, 403);
  }
});

test("unknown API routes return 404 without caching", async t => {
  const base = await startServer(t);
  const response = await fetch(base + "/api/does-not-exist");
  assert.equal(response.status, 404);
  assert.equal(response.headers.get("cache-control"), "no-store, private");
});

test("oversized challenge JSON is rejected with 413", async t => {
  const base = await startServer(t);
  const response = await fetch(base + "/api/device/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
    body: JSON.stringify({ username: "alper", deviceId: "A".repeat(32), purpose: "login", padding: "x".repeat(9000) })
  });
  assert.equal(response.status, 413);
});

test("malformed JSON is rejected with 400", async t => {
  const base = await startServer(t);
  const response = await fetch(base + "/api/device/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
    body: "{"
  });
  assert.equal(response.status, 400);
});

test("wrong login credentials do not disclose account existence", async t => {
  const base = await startServer(t);
  const deviceId = "A".repeat(32);
  const existing = await fetch(base + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
    body: JSON.stringify({ username: "alper", password: "wrong-password", deviceId, challengeId: "missing", signature: "A".repeat(80) })
  });
  const missing = await fetch(base + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
    body: JSON.stringify({ username: "does-not-exist", password: "wrong-password", deviceId, challengeId: "missing", signature: "A".repeat(80) })
  });
  assert.equal(existing.status, 401);
  assert.equal(missing.status, 401);
  assert.deepEqual(await existing.json(), await missing.json());
});
