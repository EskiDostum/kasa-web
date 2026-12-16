# Kasa Web

Browser based web conversion scaffold for the existing Kasa vault. The browser encrypts vault data; the Node API owns Turso access tokens and performs revision guarded writes with read-after-write verification.

## Run locally

Requires Node.js 20 or newer. Copy `.env.example` to `.env`, configure the values below, then run `npm start` and open `http://localhost:8787`. Do not commit `.env` or send it to anyone.

Create a session key with:

```text
node -e "process.stdout.write(require('node:crypto').randomBytes(48).toString('base64url'))"
```

Generate a separate password hash for each account with `node create-user-hash.js`. The helper asks for the password without echoing it and outputs one `*_PASSWORD_HASH` value. Use unique passwords of at least 12 characters. The value must match that account's current vault master password, because the same password unlocks the existing encrypted Turso payload. If a desktop vault still uses the temporary `123`, change it in the desktop app and confirm its Turso sync before setting the web hash. Add each result to `.env` or, for deployment, the hosting provider's secret manager. Do not use `123` for an internet accessible service.

Set these account values independently in the hosting provider's secret/environment settings, not in GitHub files:

- Alper: `ALPER_TURSO_URL`, `ALPER_TURSO_TOKEN`, `ALPER_PASSWORD_HASH`, `ALPER_DEVICE_SETUP_CODE`
- Qorvena: `QORVENA_TURSO_URL`, `QORVENA_TURSO_TOKEN`, `QORVENA_PASSWORD_HASH`, `QORVENA_DEVICE_SETUP_CODE`
- Dodo: `DODO_TURSO_URL`, `DODO_TURSO_TOKEN`, `DODO_PASSWORD_HASH`, `DODO_DEVICE_SETUP_CODE`

The Dodo account can remain unconfigured until its database is ready. The API never returns these tokens to the browser. It selects the database based on the authenticated username and fixed user ID. `.env.example` contains placeholders only; create a local `.env` for development or use the Render dashboard for deployment. `.gitignore` excludes `.env` and other `.env.*` files (except this example). Never commit actual URLs with credentials, tokens, password hashes, setup codes, or a populated `.env`.

## Existing Turso schema

The API expects the existing table and does not create it:

```sql
kasa_vault(user_id, vault_salt, payload, revision)
```

The payload is base64 encoded JSON containing an encrypted envelope. New envelopes preserve the desktop app's format: PBKDF2-HMAC-SHA256 with 600,000 iterations, AES-256-CBC encryption, and HMAC-SHA256 authentication. Existing 310,000 iteration v1 envelopes can be opened and are rewritten in v2 when a client migrates them. The API validates the envelope shape but cannot decrypt it.

## Deployment requirements

Remote access needs a public HTTPS origin and a Node host running this API. Put `APP_ORIGIN`, `SESSION_SECRET`, password hashes, database URLs, and Turso tokens in host secrets. Configure HTTPS at the host or reverse proxy. Do not serve this app from a static file host: the API is required to keep Turso tokens out of the browser.

### Render setup

The repository includes `render.yaml` for a Frankfurt Node web service. In Render, create a Blueprint from `EskiDostum/kasa-web` on the `main` branch. Render builds and deploys each pushed commit. The Blueprint generates `SESSION_SECRET` and declares the Turso URLs, tokens, password hashes, and first-device setup codes as values to enter in Render; they are not populated in this repository. Enter them in the Render dashboard under the service's **Environment** settings (or when prompted during Blueprint creation); leave the Dodo values blank until that account is ready. `APP_ORIGIN` is derived from Render's service URL. Do not send live credentials in chat or commit them to GitHub.

Before making the service available, set each configured account's password hash to a strong password that already unlocks that account's encrypted vault. Generate hashes locally with `node create-user-hash.js`; never put plaintext passwords, Turso tokens, or real `.env` files in GitHub. The existing temporary `123` password is not suitable for an internet facing service. Do not deploy until those account passwords have been changed and verified against the Turso vaults.

The deployment requires a Node web-service plan that stays available for the intended use. Render account connection, service creation, secret entry, and any plan charges must be completed in the Render dashboard by the owner.

The HTTPS session cookie uses the `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`. The browser locks the vault after 10 minutes without activity; server sessions expire after 8 hours idle or 12 hours total. The UI clears decrypted views and form fields when locked, and the client verifies that the server session belongs to the selected account before processing vault data. Mutating API routes check both the exact origin and Fetch Metadata. The API sends a restrictive Content Security Policy and other browser security headers. Turso calls reject redirects so a database bearer token is never followed to another host. Login and device operations use bounded in-memory throttling, including challenge issuance, pairing status checks, wrong passwords, and invalid pairing codes. The client address is read only from the direct socket address; forwarded IP headers are not trusted because they can be supplied by a caller. The server keeps sessions and throttling state in memory, so a restart signs users out and resets limits. Keep a single instance unless shared storage and distributed rate limiting are added.

## Local/offline behavior

After a successful first online login, the browser caches the app shell and stores only encrypted vault payloads in IndexedDB. It can unlock and edit that device's cached vault while offline, then uploads pending changes when the API is reachable. Concurrent edits show a choice between the device copy and the Turso copy; the unselected encrypted copy is retained in that browser's IndexedDB. Clearing browser storage or losing the device removes that device's offline copy; a fully synchronized Turso copy remains available on a newly configured device.

## Device access model

MAC addresses cannot identify a browser over the public internet. The app instead creates a non-exportable ECDSA key in each browser profile. The server stores only the public key. Every online login requires the account password and a fresh signature from a registered browser key; normal logins do not ask for an extra code. A first device is registered with that account's setup code. Additional devices create an expiring pairing code which an already approved device accepts after the account password is re-entered. Approved devices can be revoked from the device list.

This binds approval to a browser profile, not a physical machine or hardware-backed authenticator. A copied browser profile or malware running as the user may copy or use its key. It blocks password-only login from a new browser, but it is weaker than hardware-backed WebAuthn/passkeys. Do not treat a MAC address or this browser key as protection from malware on an already approved computer.

The app does not create the security tables automatically. Run `security-schema.sql` in each account's Turso database before using the device flows. Before first deployment, create a unique setup code for each configured account and set `ALPER_DEVICE_SETUP_CODE`, `QORVENA_DEVICE_SETUP_CODE`, and later `DODO_DEVICE_SETUP_CODE` in the host's secret manager. Generate a code locally with:

```text
node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))"
```

Keep these codes private. They are accepted only while that account has no registered devices. If all approved devices are lost, recovery requires an owner to reset that account's device rows in Turso and use its setup code again.

## Current rollout boundary

This is an initial web conversion, not a production deployment. Account passwords are set through server secrets; the desktop password change dialog has not yet been ported. Account recovery, persistent sessions/rate limits, and independent backups/version history still need implementation before using it as the only password store. Device approval is browser-profile based and is not hardware-backed WebAuthn. The desktop app remains a separate client and should not be updated from this web scaffold until cross-client migration is deliberately verified.
