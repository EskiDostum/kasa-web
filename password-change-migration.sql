-- Run once in each existing web-only Turso database before deploying password changes.
ALTER TABLE kasa_vault ADD COLUMN password_hash TEXT;
