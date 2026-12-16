"use strict";
const crypto = require("node:crypto");
const readline = require("node:readline");
const ITERATIONS = 600000;
const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const prompt = text => new Promise(resolve => rl.question(text, resolve));
function secretPrompt(text) {
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    if (!input.isTTY || !input.setRawMode) return reject(new Error("Ana parolayı gizli girmek için Windows Terminal veya gerçek bir konsol aç."));
    process.stdout.write(text); let value = "";
    const done = result => { input.removeListener("data", onData); input.setRawMode(false); input.resume(); process.stdout.write("\n"); resolve(result); };
    const onData = data => { for (const char of data.toString("utf8")) { if (char === "\u0003") { input.removeListener("data", onData); input.setRawMode(false); input.resume(); reject(new Error("İptal edildi.")); return; } if (char === "\r" || char === "\n") return done(value); if (char === "\u007f" || char === "\b") { value = value.slice(0, -1); continue; } if (char >= " ") value += char; } };
    input.setRawMode(true); input.resume(); input.on("data", onData);
  });
}
async function main() {
  const user = (await prompt("Hesap (alper, yarımgötdodo, qorvena): ")).trim().toLocaleLowerCase("tr-TR");
  if (!["alper", "yarımgötdodo", "qorvena"].includes(user)) throw new Error("Bilinmeyen hesap.");
  rl.close();
  const password = await secretPrompt("Bu hesap için güçlü ana parola (gizli): ");
  if (password.length < 12) throw new Error("En az 12 karakter kullan.");
  const salt = crypto.randomBytes(16);
  const digest = await new Promise((resolve, reject) => crypto.pbkdf2(password, salt, ITERATIONS, 32, "sha256", (err, key) => err ? reject(err) : resolve(key)));
  const envName = user === "alper" ? "ALPER_PASSWORD_HASH" : user === "qorvena" ? "QORVENA_PASSWORD_HASH" : "DODO_PASSWORD_HASH";
  process.stdout.write(`\n${envName}=pbkdf2-sha256$${ITERATIONS}$${salt.toString("base64")}$${digest.toString("base64")}\n`);
  rl.close();
}
main().catch(error => { process.stderr.write(error.message + "\n"); rl.close(); process.exitCode = 1; });
