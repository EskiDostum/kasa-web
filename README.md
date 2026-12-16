# Kasa Web

Browser based web conversion scaffold for the existing Kasa vault. The browser encrypts vault data; the Node API owns Turso access tokens and performs revision guarded writes with read-after-write verification.

## Run locally

Requires Node.js 20 or newer. Copy `.env.example` to `.env`, configure the values below, then run `npm start` and open `http://localhost:8787`. Do not commit `.env` or send it to anyone.

Create a session key with:

```text
node -e "process.stdout.write(require('node:crypto').randomBytes(48).toString('base64url'))"
```

Generate a separate password hash for each account with `node create-user-hash.js`. The helper asks for the password without echoing it and outputs one `*_PASSWORD_HASH` value. Use unique passwords of at least 12 characters. The value must match that account's current vault master password, because the same password unlocks the existing encrypted Turso payload. If a desktop vault still uses the temporary `123`, change it in the desktop app and confirm its Turso sync before setting the web hash. Add each result to `.env` or, for deployment, the hosting provider's secret manager. Do not use `123` for an internet accessible service.

Set the three account secrets independently:

- `ALPER_TURSO_URL`, `ALPER_TURSO_TOKEN`, `ALPER_PASSWORD_HASH`
- `QORVENA_TURSO_URL`, `QORVENA_TURSO_TOKEN`, `QORVENA_PASSWORD_HASH`
- `DODO_TURSO_URL`, `DODO_TURSO_TOKEN`, `DODO_PASSWORD_HASH`

The Dodo account can remain unconfigured until its database is ready. The API never returns these tokens to the browser. It selects the database based on the authenticated username and fixed user ID.

## Existing Turso schema

The API expects the existing table and does not create it:

```sql
kasa_vault(user_id, vault_salt, payload, revision)
```

The payload is base64 encoded JSON containing an encrypted envelope. New envelopes preserve the desktop app's format: PBKDF2-HMAC-SHA256 with 600,000 iterations, AES-256-CBC encryption, and HMAC-SHA256 authentication. Existing 310,000 iteration v1 envelopes can be opened and are rewritten in v2 when a client migrates them. The API validates the envelope shape but cannot decrypt it.

## Deployment requirements

Remote access needs a public HTTPS origin and a Node host running this API. Put `APP_ORIGIN`, `SESSION_SECRET`, password hashes, database URLs, and Turso tokens in host secrets. Configure HTTPS at the host or reverse proxy. Do not serve this app from a static file host: the API is required to keep Turso tokens out of the browser.

### Render setup

The repository includes `render.yaml` for a Frankfurt Node web service. In Render, create a Blueprint from `EskiDostum/kasa-web` on the `main` branch. Render builds and deploys each pushed commit. The Blueprint generates `SESSION_SECRET` and keeps the Turso URLs, tokens, and password hashes out of Git. Enter those secret values in Render when prompted; leave the Dodo values blank until that account is ready. `APP_ORIGIN` is derived from Render's service URL.

Before making the service available, set each configured account's password hash to a strong password that already unlocks that account's encrypted vault. Generate hashes locally with `node create-user-hash.js`; never put plaintext passwords, Turso tokens, or real `.env` files in GitHub. The existing temporary `123` password is not suitable for an internet facing service. Do not deploy until those account passwords have been changed and verified against the Turso vaults.

The deployment requires a Node web-service plan that stays available for the intended use. Render account connection, service creation, secret entry, and any plan charges must be completed in the Render dashboard by the owner.

The session cookie is HttpOnly and SameSite=Strict; mutating API routes check the request origin. Login attempts are rate limited. The server keeps sessions in memory, so a service restart signs everyone out. Use one application instance unless a shared session store is added.

## Local/offline behavior

After a successful first online login, the browser caches the app shell and stores only encrypted vault payloads in IndexedDB. It can unlock and edit that device's cached vault while offline, then uploads pending changes when the API is reachable. Concurrent edits show a choice between the device copy and the Turso copy; the unselected encrypted copy is retained in that browser's IndexedDB. Clearing browser storage or losing the device removes that device's offline copy; a fully synchronized Turso copy remains available on a newly configured device.

## Device access model

MAC addresses cannot be used to identify a browser over the public internet. Routers replace them as packets leave a local network, browsers do not expose them to websites, and MACs can be spoofed on a local network. This scaffold authenticates fixed usernames with server verified password hashes. It does **not yet** implement registered device allowlisting, passkeys, or multi-factor authentication. Add WebAuthn/passkey authentication and a persistent device registration/approval store before production use if access must be limited to previously approved devices.

## Current rollout boundary

This is an initial web conversion, not a production deployment. Account passwords are set through server secrets; the desktop password change dialog has not yet been ported. Device registration/approval, account recovery, persistent sessions, and independent backups/version history still need implementation before using it as the only password store. The desktop app remains a separate client and should not be updated from this web scaffold until cross-client migration is deliberately verified.
