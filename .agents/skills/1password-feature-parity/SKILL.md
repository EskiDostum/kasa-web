---
name: 1password-feature-parity
description: >-
  Use this skill when designing, reviewing, or implementing password-manager features
  or cryptographic migrations in kasa-web (categories, TOTP/2FA, Watchtower, password
  generator, search, trash/archive, AES-GCM/Secret Key, Emergency Kit, sharing, imports,
  or WebAuthn) to stay aligned with 1Password standards and kasa-web's zero-data-loss model.
---

# Kasa Web — 1Password Feature Parity & Crypto Safety Workflow

## 1. Benchmark & Threat-Model Check
Before writing code for a new feature or crypto change:
- **Client-side first**: Compute Watchtower checks, TOTP codes (`HMAC-SHA1/256/512` via WebCrypto), password strength/entropy, passphrase generation, search, and sorting entirely in the browser.
- **Privacy boundary**: External breach lookups (e.g., Have I Been Pwned k-anonymity) must send at most a 5-hex SHA-1 prefix and remain strictly opt-in.
- **Data schema compatibility**: Make new entry fields optional with safe defaults in `normalizeVault()` so existing encrypted vaults load seamlessly.

## 2. Crypto-Agility & Zero-Data-Loss Checklist
Whenever touching encryption, KDF, or envelope logic (see `docs/password-manager-security-guide.md` for full threat-model reference):
- **Expand–Contract**: Add the new envelope reader without removing or altering any legacy reader (`Version: 1`, `Version: 2`, `Version: 3`). Reject unknown future versions fail-closed.
- **Anti-downgrade & rollback (`zkae.io`)**: Reject silent `Version`, `KdfIterations`, or `HasSecretKey` downgrades on server writes and alert loudly on unexpected client rollbacks/downgrades.
- **Unicode normalization caution**: Never apply `NFKD`/`NFC` inside existing `v1`/`v2`/`v3` readers; gate normalization behind a new envelope/auth version only.
- **Optional `AUTH_PEPPER` & SRI**: Keep unpeppered hashes readable alongside `$p1` peppered hashes, and ensure `/app.js` and `/styles.css` carry valid `sha384-...` Subresource Integrity hashes.
- **Self-describing headers**: Carry `Version`, `Cipher`, `Kdf`, `KdfIterations`, and `HasSecretKey` inside the envelope and bind metadata via AEAD `AAD` (avoid binding unstable server IDs that break `.kasa` export/import).
- **Pre-migration backup**: Call `archivePreMigrationCopy()` before re-encrypting legacy ciphertext so the original untouched blob remains recoverable in IndexedDB.
- **Decrypt-before-overwrite**: Call `verifyPayloadWithCurrentKeys()` before writing to IndexedDB or uploading to Turso (including `persistVault`, `changeMasterPassword`, Secret Key toggle, and migrations).
- **Golden vectors**: Add a new immutable golden vector to `tests/crypto-safety.test.js` without modifying existing vectors; include tamper, wrong-password, unknown-version, and migration drill tests.

## 3. Feature Parity Checklist
- **Item model**: Support typed items (`login`, `card`, `bank`, `identity`, `note`, `api`, `ssh`, `license`, `wifi`), `Tags`, `CustomFields`, `Totp`, `Archived`, `DeletedAt`, timestamps, and per-item `History`.
- **Entry UX**: Copy buttons for every non-empty field, `Reveal` + `Large Type` for secrets, guarded 30s clipboard clearing (including generator & TOTP copies), and safe `http:`/`https:`-only launch links.
- **Search & shortcuts**: Search title, username, URL, group, notes, tags, non-secret typed fields, and custom field labels; support quoted exact phrases and keyboard shortcuts (`Ctrl/Cmd+K`, `Ctrl/Cmd+Alt+N`, `Ctrl/Cmd+Shift+L`, `Esc`).
- **Recovery & Emergency Kit**: Require explicit Emergency Kit download/confirmation before enabling optional 128-bit Secret Key (2SKD), and keep encrypted `.kasa` export/import working.

## 4. Implementation & Verification Steps
1. Check `public/index.html` (CSP + Turkish labels), `public/app.js` (DOM builders, zero `innerHTML`), `public/sw.js` (bump cache + `?v=`), and `server.js` (auth/Origin/validation).
2. If touching SQL tables, update `security-schema.sql` and add an idempotent migration SQL file.
3. Run `node --check` on modified JS files, verify DOM ID alignment, and run `npm test`.
4. Update `README.md` so documented behavior matches code.
