# Kasa Web

Standalone browser-based password vault. It uses dedicated web-only Turso databases and does not connect to or synchronize with the desktop Kasa databases. The browser encrypts vault data; the Node API owns Turso access tokens and performs revision-guarded writes with read-after-write verification.

## Run locally

Requires Node.js 20 or newer. Copy `.env.example` to `.env`, configure the values below, then run `npm start` and open `http://localhost:8787`. Create separate web-only Turso databases and never reuse desktop database URLs or tokens. Do not commit `.env` or send it to anyone.

Create a session key with:

```text
node -e "process.stdout.write(require('node:crypto').randomBytes(48).toString('base64url'))"
```

Generate a separate password hash for each web account with `node create-user-hash.js`. The helper asks for the password without echoing it and outputs one `*_PASSWORD_HASH` value. Use unique passwords of at least 12 characters. This password becomes the web vault's master password; it does not need to match any desktop password because the web vault has a separate, initially empty database. Add each result to `.env` or, for deployment, the hosting provider's secret manager. Do not use `123` for an internet-accessible service.

Set these account values independently in the hosting provider's secret/environment settings, not in GitHub files:

- Alper: `ALPER_WEB_TURSO_URL`, `ALPER_WEB_TURSO_TOKEN`, `ALPER_PASSWORD_HASH`, `ALPER_DEVICE_SETUP_CODE`
- Qorvena: `QORVENA_WEB_TURSO_URL`, `QORVENA_WEB_TURSO_TOKEN`, `QORVENA_PASSWORD_HASH`, `QORVENA_DEVICE_SETUP_CODE`
- Dodo: `DODO_WEB_TURSO_URL`, `DODO_WEB_TURSO_TOKEN`, `DODO_PASSWORD_HASH`, `DODO_DEVICE_SETUP_CODE`

Create a separate web-only Turso database for each enabled account and use its URL/token above; never point these variables to the desktop databases. An account may remain unconfigured until its web database is ready. A configured password hash lets the service authenticate that account; if its database URL/token are missing, a correct password receives a database-configuration error while an incorrect password receives the normal login error. The API never returns database tokens to the browser. It selects the database based on the authenticated username and fixed user ID. `.env.example` contains blank placeholders only; create a local `.env` for development or use the Render dashboard for deployment. `.gitignore` excludes `.env` and other `.env.*` files (except this example). Never commit actual URLs with credentials, tokens, password hashes, setup codes, or a populated `.env`.

## New web-only Turso schema

Run `security-schema.sql` in each new web-only Turso database before using the app. It creates the empty vault table and device-management tables. The API does not create or alter tables automatically. Do not run this as a way to reuse a desktop database; configure separate web databases instead.

The first successful web login creates a new, empty vault in the web database. Its payload is base64-encoded JSON containing a `Version: 3` encrypted envelope using PBKDF2-HMAC-SHA256 (600,000 iterations), `HKDF-SHA256` key derivation, and `AES-256-GCM` authenticated encryption with header/salt `AAD` (plus optional opt-in 128-bit `2SKD` Secret Key). Legacy `Version: 1` (310,000 iterations) and `Version: 2` (600,000 iterations, `AES-256-CBC` + `HMAC-SHA256`) vaults remain permanently readable and archive an untouched `pre-migration:...` backup before upgrading in place. The desktop database and its vault contents are not imported.

## Deployment requirements

Remote access needs a public HTTPS origin and a Node host running this API. Put `APP_ORIGIN`, `SESSION_SECRET`, password hashes, dedicated web database URLs, and web database tokens in host secrets. Configure HTTPS at the host or reverse proxy. Do not serve this app from a static file host: the API is required to keep Turso tokens out of the browser.

### Render setup

The repository includes `render.yaml` for a Frankfurt Node web service. In Render, create a Blueprint from `EskiDostum/kasa-web` on the `main` branch. Render builds and deploys each pushed commit. The Blueprint generates `SESSION_SECRET` and declares the web-only Turso URLs/tokens, password hashes, and first-device setup codes as values to enter in Render; they are not populated in this repository. Create new Turso databases specifically for the web app, run `security-schema.sql` in each, then enter their credentials under the service's **Environment** settings (or when prompted during Blueprint creation). Do not use the desktop database credentials. An account can be left without its web database until it is ready; in that case, its password hash can still be checked before the API reports the missing connection. `APP_ORIGIN` is derived from Render's service URL. Do not send live credentials in chat or commit them to GitHub.

Before making the service available, set each configured account's hash to a strong web master password using `node create-user-hash.js`; the first login creates an empty web vault encrypted by that password. Never put plaintext passwords, Turso tokens, or real `.env` files in GitHub. For each existing web database, run `resilience-migration.sql` once before deploying history, recovery, and persistent session features. `password-change-migration.sql` remains available for deployments that only need the password-change column. New databases get all columns and tables from `security-schema.sql`.

The deployment requires a Node web-service plan that stays available for the intended use. Render account connection, service creation, secret entry, and any plan charges must be completed in the Render dashboard by the owner.

The HTTPS session cookie uses the `__Host-` prefix (host-only, no `Domain`), `Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`; logout and expired-session responses clear it with `Max-Age=0` and `Expires=Thu, 01 Jan 1970 00:00:00 GMT`. API responses send `Cache-Control: no-store, private`, `Pragma: no-cache`, `Vary: Origin, Cookie`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `Cross-Origin-Embedder-Policy: require-corp`, while browser `api()` requests are restricted to relative `/api/...` paths with `credentials: "same-origin"`. Both the browser vault lock and server sessions expire after **15 minutes** of inactivity by default (configurable on the server via `SESSION_IDLE_MINUTES` `[1–60]` and `SESSION_MAX_MINUTES` `[SESSION_IDLE_MINUTES–720]`, default 8 hours absolute maximum while active, and selectable in **Oturum & etkinlik** as `1 / 5 / 10 / 15 / 30` minutes capped by the server ceiling). Idle background `/api/session/ping` requests do not extend server expiry, and expired rows are deleted from `kasa_sessions` when detected. The UI clears decrypted views, Secret Key memory, and form fields when locked, and the client verifies that the server session belongs to the selected account before processing vault data. Mutating API routes check both the exact origin and Fetch Metadata. The API sends a restrictive Content Security Policy and other browser security headers. Turso calls reject redirects so a database bearer token is never followed to another host. Login and device operations use bounded throttling: sessions (`kasa_sessions`) and login failure counters (`kasa_login_failures`) are persisted in Turso when available, while short-lived device challenges, pairing attempts, and request-window counters remain in memory. The client address is read only from the direct socket address; forwarded IP headers are not trusted because they can be supplied by a caller. Keep a single instance unless shared storage for challenges and distributed rate limiting are added.

## Local/offline behavior

After a successful first online login, the browser caches the app shell (matched by pathname so versioned `?v=` URLs still work offline) and stores only encrypted vault payloads in IndexedDB. It can unlock and edit that device's cached vault while offline, then uploads pending changes when the API is reachable. If a new web database is empty, prior browser-local vault data is archived locally and not imported; the web vault starts empty. Concurrent edits show a choice between the device copy and the Turso copy; the unselected encrypted copy is retained in that browser's IndexedDB. Clearing browser storage or losing the device removes that device's offline copy; a fully synchronized Turso copy remains available on a newly configured device.

## Vault UX features

- **Archive & Recently Deleted**: Entries can be archived or soft-deleted (`DeletedAt`), restored, permanently purged, or cleared with **Çöpü boşalt**. Older encrypted vaults without these optional fields normalize cleanly on load.
- **Reveal, Large Type & Copy**: Secret fields support **Göster / Gizle**, color-coded **Büyük** display, and guarded 30-second clipboard clearing (also applied to passwords copied from the generator). URLs expose a safe `http:`/`https:`-only **Aç** link.
- **Search, Tags & Sorting**: Search matches title, username, URL, group, notes, and comma-separated tags, including exact quoted phrases (`"..."`). Entries support sorting by favorites, title, or last updated.
- **Password Generator**: Supports both random passwords (with ambiguous-character exclusion `0/O`, `1/l/I`) and memorable passphrases, plus a live strength/entropy meter in the generator and editor.
- **Keyboard Shortcuts**: `Ctrl/Cmd+K` focuses search, `Ctrl/Cmd+Alt+N` creates a new entry, `Ctrl/Cmd+Shift+L` locks the vault, and `Esc` clears an active search query.
- **Rich Item Categories & Custom Fields**: Supports `login`, `card`, `bank`, `identity`, `note`, `api`, `ssh`, `license`, and `wifi` item types with category sidebar filtering and per-entry custom fields (plain or concealed).
- **Built-in TOTP / 2FA**: Pure WebCrypto RFC 6238 generator supporting Base32 secrets and `otpauth://totp/...` URIs (`SHA-1`/`SHA-256`/`SHA-512`, 6–8 digits) with live countdown and guarded clipboard copy.
- **Local Watchtower**: Client-side security health dashboard scoring weak/reused passwords, `http://` URLs, logins missing TOTP, expiring cards/licenses, and duplicate entries without sending vault data externally.
- **Entry History & External Import**: Keeps the last 10 versions per entry with one-click restore, and imports Bitwarden JSON or CSV exports without deleting existing items.
- **Sessions & Audit UI**: Adds authenticated `GET /api/sessions`, `POST /api/sessions/revoke` (using hashed session fingerprints), and `GET /api/audit` endpoints backed by existing tables.
- **Version 3 AEAD, Opt-in Secret Key (2SKD) & Emergency Kit**: New writes use `AES-256-GCM` with `AAD` bound to header fields and salt. Users can optionally enable a 128-bit client-side Secret Key (`K3-...`) combined via `HKDF-SHA256` XOR; enabling requires downloading an offline printable HTML Emergency Kit (without inline scripts or the master password). Every write and migration runs round-trip decryption verification first, and immutable golden test vectors guard `v1`, `v2`, `v3`, and `v3+2SKD` backward compatibility.
- **Auth v2 (No Master Password Over the Wire)**: Accounts can upgrade with one click in **Parolayı değiştir** (or automatically on password rotation) to `authv2`, deriving a domain-separated `authKey` (`PBKDF2-SHA256` → `HKDF-SHA256`, info `kasa-web-auth-v2`) in the browser so the master password is never transmitted to `/api/login` or password-change endpoints. Legacy `pbkdf2-sha256` accounts remain supported until upgraded.
- **Master Password Re-prompt**: Individual items can be marked `RequireReprompt` to re-verify the master password locally (constant-time SHA-256 compare) before revealing, viewing in Large Type, copying secrets, editing, or permanently deleting.
- **Opt-in HIBP `k-anonymity` Breach Check**: Inside Watchtower, users can explicitly opt in to check active passwords via the authenticated `POST /api/watchtower/pwned-range` server proxy (`Add-Padding: true`, strict CSP `connect-src 'self'` unchanged). Only the 5-hex SHA-1 prefix leaves the browser; full hashes and passwords never do, and user IPs are not exposed to HIBP.
- **Optional WebAuthn / Passkey 2FA**: Zero-dependency `ES256`/`RS256` passkey registration and login assertion with `rpIdHash`, `origin`, single-use `challenge`, `UP` flag, and monotonic `signCount` clone detection. Run `passkey-migration.sql` once on existing databases (`security-schema.sql` includes `kasa_passkeys` for new databases). Accounts with no registered passkeys continue logging in with password/Auth v2 + ECDSA browser device key.
- **KDF Status (`Argon2id` / `Version: 4`)**: WebCrypto does not provide native `Argon2id`; because `kasa-web` enforces a zero-runtime-dependency policy, `Version: 3` uses `PBKDF2-SHA256` (600,000 iterations) + `HKDF-SHA256` + `AES-256-GCM`. Adding an audited `Argon2id` WASM module as `Version: 4` remains a deliberate future opt-in decision.
- **Hardening, Modularity & UX Polish**: Pure server security logic lives in zero-dependency modules (`lib/auth-hash.js`, `lib/hibp.js`, `lib/webauthn.js`). Passkey errors (`PASSKEY_REQUIRED`/`PASSKEY_FAILED`) never fall back to offline login; `RequireReprompt` covers live TOTP codes, entry history/restore, and trash emptying; `authorized()` cross-checks `user_id`/`username` against each queried DB; per-user session/challenge quotas prevent noisy-neighbor eviction; login skips redundant offline PBKDF2 derivation when `authTag` matches; native `confirm()`/`prompt()` dialogs are replaced with themed `<dialog>` modals; Watchtower reminds about stale `.kasa` backups (>30d), missing passkeys, and trash older than 30 days; PWA includes SVG icons (`192`/`512`); and `node create-user-hash.js --v2` emits `authv2` hashes directly.

## Changing the master password

Use the in-app **Parolayı değiştir** action while online. First bring other devices online and let them synchronize; pending changes on another device may not be recoverable after rotation. The browser decrypts the current vault and encrypts it with a new random salt and the new password. The API verifies the current password, then updates the encrypted vault and its PBKDF2-SHA256 password verifier in one Turso row update. After a successful change, the stored verifier takes precedence over the Render `*_PASSWORD_HASH` value; that environment value remains the initial fallback if the database has no verifier. Existing sessions on other devices are invalidated, but their offline copies cannot be remotely erased and remain encrypted under the old password until replaced or cleared. Back up the vault row and verifier together; restoring an older database backup can restore the older password verifier and encrypted vault.

## Device access model

MAC addresses cannot identify a browser over the public internet. The app instead creates a non-exportable ECDSA key in each browser profile. The server stores only the public key. Every online login requires the account password and a fresh signature from a registered browser key; normal logins do not ask for an extra code. A first device is registered with that account's setup code. Additional devices create an expiring pairing code which an already approved device accepts after the account password is re-entered. Approved devices can be revoked from the device list.

This binds approval to a browser profile, not a physical machine or hardware-backed authenticator. A copied browser profile or malware running as the user may copy or use its key. It blocks password-only login from a new browser, but it is weaker than hardware-backed WebAuthn/passkeys. Do not treat a MAC address or this browser key as protection from malware on an already approved computer.

The app does not create tables automatically. Run `security-schema.sql` in each new web-only Turso database before using the device flows. Before first deployment, create a unique setup code for each configured account and set `ALPER_DEVICE_SETUP_CODE`, `QORVENA_DEVICE_SETUP_CODE`, and later `DODO_DEVICE_SETUP_CODE` in the host's secret manager. Generate a code locally with:

```text
node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))"
```

Keep these codes private. They are accepted only while that account has no registered devices. If all approved devices are lost, recovery requires an owner to reset that account's device rows in Turso and use its setup code again.

## Current rollout boundary
This is a standalone web vault, not a replacement for a hardware-backed enterprise password manager. Its database and credentials must remain separate from the desktop app. Vault history, encrypted export/import, account recovery, persistent sessions, and login failure state are implemented, but Turso/PITR backups and independent disaster-recovery copies still require host-level configuration. Device approval is browser-profile based and is not hardware-backed WebAuthn.
