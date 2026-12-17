-- Run once in each new web-only Turso database. Never reuse a desktop database.
-- The application deliberately does not create or alter tables automatically.

CREATE TABLE IF NOT EXISTS kasa_vault (
  user_id TEXT PRIMARY KEY NOT NULL,
  vault_salt TEXT NOT NULL,
  payload TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision >= 1),
  password_hash TEXT
);

CREATE TABLE IF NOT EXISTS kasa_devices (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  device_name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at TEXT,
  is_initial INTEGER NOT NULL DEFAULT 0 CHECK (is_initial IN (0, 1)),
  PRIMARY KEY (user_id, device_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS kasa_devices_one_initial
  ON kasa_devices(user_id) WHERE is_initial = 1;

CREATE TABLE IF NOT EXISTS kasa_device_pairings (
  request_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  device_name TEXT NOT NULL,
  code_hash TEXT UNIQUE,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER
);

CREATE INDEX IF NOT EXISTS kasa_device_pairings_pending
  ON kasa_device_pairings(user_id, expires_at, approved_at);
