-- Run once on existing web-only Turso databases to enable optional WebAuthn/Passkey 2FA.
-- New databases receive this table automatically from security-schema.sql.

CREATE TABLE IF NOT EXISTS kasa_passkeys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  name TEXT NOT NULL,
  public_key_spki TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS kasa_passkeys_user
  ON kasa_passkeys(user_id);
