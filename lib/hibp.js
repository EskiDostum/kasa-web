"use strict";

async function fetchHibpRange(prefix, fetchImpl = fetch) {
  const clean = String(prefix || "").toUpperCase();
  if (!/^[0-9A-F]{5}$/.test(clean)) throw Object.assign(new Error("HIBP öneki 5 hex karakter olmalı."), { status: 400 });
  let response;
  try {
    response = await fetchImpl(`https://api.pwnedpasswords.com/range/${clean}`, {
      method: "GET",
      redirect: "error",
      headers: { "Add-Padding": "true", "User-Agent": "kasa-web-watchtower/1.0" },
      signal: AbortSignal.timeout(5000)
    });
  } catch {
    throw Object.assign(new Error("HIBP servisine ulaşılamadı; yerel Watchtower kontrolleri çalışmaya devam ediyor."), { status: 502 });
  }
  if (!response.ok) throw Object.assign(new Error("HIBP servisi geçici olarak yanıt veremedi."), { status: 502 });
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > 262144) throw Object.assign(new Error("HIBP yanıtı beklenenden büyük."), { status: 502 });
  const lines = text.split(/\r?\n/).map(line => line.trim().toUpperCase()).filter(line => /^[0-9A-F]{35}:\d+$/.test(line));
  return { prefix: clean, suffixes: lines.join("\n") };
}

module.exports = { fetchHibpRange };
