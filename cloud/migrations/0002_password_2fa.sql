-- Passwords and two-step verification. Run once on an existing database: npm run db:migrate:remote
ALTER TABLE users ADD COLUMN pw_hash TEXT;              -- hash of the app's password verifier (never the password)
ALTER TABLE users ADD COLUMN pw_salt TEXT;
ALTER TABLE users ADD COLUMN fails INTEGER NOT NULL DEFAULT 0;       -- wrong passwords in a row
ALTER TABLE users ADD COLUMN lock_until INTEGER NOT NULL DEFAULT 0;  -- password sign-in paused until then
ALTER TABLE users ADD COLUMN totp TEXT;                 -- authenticator secret (base32) while two-step is on
ALTER TABLE users ADD COLUMN totp_new TEXT;             -- secret being set up, not active yet
ALTER TABLE users ADD COLUMN totp_last INTEGER NOT NULL DEFAULT 0;   -- last accepted 30-second step (no reuse)
ALTER TABLE users ADD COLUMN backup TEXT;               -- JSON list of hashed backup codes, each used once

-- Signing in halfway: the password or email code was right, the authenticator code is still to come.
CREATE TABLE IF NOT EXISTS tickets (
  hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  expires INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
