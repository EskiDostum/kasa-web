---
description: Architecture, security, crypto-agility, and zero-data-loss guardrails for kasa-web.
---

# Kasa Web Development Rules

- **Zero-dependency stack**: Keep Node.js `>=20` runtime and vanilla HTML/CSS/JS frontend with no new npm runtime dependencies unless explicitly approved.
- **Browser-side encryption boundary**: Vault plaintext must never leave the browser. The API only stores encrypted vault envelopes, salts, revisions, public device keys, and password verifiers; never return Turso URLs or tokens to clients.
- **Crypto-agility & zero-data-loss (NON-NEGOTIABLE)**:
  - **Never delete legacy readers**: Existing vault envelope readers (`Version: 1` at 310k PBKDF2, `Version: 2` bounded `[310000, 2000000]` PBKDF2 + AES-256-CBC + HMAC-SHA256, `Version: 3` PBKDF2 + AES-256-GCM + AAD) must remain readable forever.
  - **Self-describing envelopes**: Always store version, cipher, and KDF parameters (including `authIterations` for offline verifiers) alongside the ciphertext; never assume a hardcoded iteration constant matches stored data.
  - **Immutable golden vectors**: Never overwrite or regenerate existing vectors in `tests/crypto-safety.test.js`. Every new envelope version must add its own frozen golden vector and fail-closed tamper/unknown-version test.
  - **Backup + round-trip verify before write**: Every legacy migration must archive the untouched original ciphertext (`pre-migration:...`) in IndexedDB first, and every write (`persistVault`, `changeMasterPassword`, new vault init, Secret Key changes, migration) must pass `verifyPayloadWithCurrentKeys()` before persisting or uploading.
- **Web security invariants**: Maintain strict CSP (`default-src 'self'`, no inline scripts/styles), `__Host-`/`HttpOnly`/`SameSite=Strict` cookies, exact `Origin` + `Sec-Fetch-Site` checks on mutating API routes, and redirect rejection on Turso calls. Any external fetch (e.g., optional HIBP k-anonymity check) must be explicitly opt-in.
- **Secrets & config hygiene**: Never commit real `.env` values, Turso credentials, password hashes, setup codes, or live vault exports. Schema changes must be reflected in both `security-schema.sql` and a standalone migration SQL file.
- **Offline & cache discipline**: When modifying `public/app.js`, `public/styles.css`, `public/index.html`, or `public/manifest.webmanifest`, bump `public/sw.js` cache version and query-string `?v=` values together.
- **DOM safety**: Render vault fields using `textContent` / DOM builders (never `innerHTML` with vault data).
- **Verification**: Run `node --check` and `npm test` after every code change. Update `tests/` and `README.md` when changing auth, device, vault, crypto, or HTTP security flows.
