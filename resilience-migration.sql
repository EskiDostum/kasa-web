-- Run once in each existing web-only Turso database.
ALTER TABLE kasa_vault ADD COLUMN password_hash TEXT;

CREATE TABLE IF NOT EXISTS kasa_vault_history (
  user_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  vault_salt TEXT NOT NULL,
  payload TEXT NOT NULL,
  password_hash TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, revision)
);

CREATE TABLE IF NOT EXISTS kasa_sessions (
  sid TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS kasa_sessions_username_expiry
  ON kasa_sessions(username, expires_at);

CREATE TABLE IF NOT EXISTS kasa_login_failures (
  bucket TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  until_ms INTEGER NOT NULL DEFAULT 0,
  last_attempt_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS kasa_account_recovery (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  recovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  device_count INTEGER NOT NULL,
  note TEXT
);
