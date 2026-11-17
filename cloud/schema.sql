-- Prodify Cloud database (Cloudflare D1). The server only stores encrypted objects: names are hashes and
-- contents are encrypted by the app before upload, so it can't read anyone's notes.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  plan TEXT NOT NULL DEFAULT 'free',   -- free | plus | pro
  used INTEGER NOT NULL DEFAULT 0,     -- bytes stored
  seq INTEGER NOT NULL DEFAULT 0,      -- bumped on every change; devices ask for changes since their last seq
  created INTEGER NOT NULL,
  pw_hash TEXT,                        -- hash of the app's password verifier (never the password)
  pw_salt TEXT,
  fails INTEGER NOT NULL DEFAULT 0,    -- wrong passwords in a row
  lock_until INTEGER NOT NULL DEFAULT 0,
  totp TEXT,                           -- authenticator secret while two-step verification is on
  totp_new TEXT,                       -- secret being set up, not active yet
  totp_last INTEGER NOT NULL DEFAULT 0,-- last accepted 30-second step (no reuse)
  backup TEXT,                         -- JSON list of hashed backup codes, each used once
  plan_until INTEGER NOT NULL DEFAULT 0,-- when the paid period ends (0: no end / free)
  billing TEXT,                        -- the payment provider's customer/subscription ids (JSON)
  themes INTEGER NOT NULL DEFAULT 0    -- custom themes bought (also included with Plus and Pro)
);

-- One-time sign-in codes (6 digits, 10 minutes, 5 tries). Only a hash of email + code is kept.
CREATE TABLE IF NOT EXISTS codes (
  email TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  expires INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);

-- Signed-in devices. Only a hash of each session token is kept.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  last_used INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);

-- Signing in halfway: the password or email code was right, the authenticator code is still to come.
CREATE TABLE IF NOT EXISTS tickets (
  hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  expires INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);

-- The index of each user's objects; the bytes live in R2 under "<user id>/<object id>".
-- Object ids: "account" (the account file with the locked data key), "r/<hash>" (a note, task list…),
-- "a/<name>" (a photo or PDF). Deleted objects stay as tombstones so other devices learn about the delete.
CREATE TABLE IF NOT EXISTS objects (
  user_id TEXT NOT NULL,
  id TEXT NOT NULL,
  rev INTEGER NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0,
  seq INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  PRIMARY KEY (user_id, id)
);
CREATE INDEX IF NOT EXISTS objects_seq ON objects (user_id, seq);

-- Bug reports and feature requests from the website. The email (optional) and the sender's hashed address are
-- never shown; they're for replying and for limiting spam.
CREATE TABLE IF NOT EXISTS feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,                  -- bug | idea
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',   -- Linux, Windows, Android, Web app (comma-separated)
  version TEXT NOT NULL DEFAULT '',
  section TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',      -- optional, private: only for replying
  status TEXT NOT NULL DEFAULT 'open', -- open | planned | done | hidden
  votes INTEGER NOT NULL DEFAULT 0,
  sender TEXT NOT NULL DEFAULT '',     -- hash of the sender's IP address, for the hourly limit
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS feedback_list ON feedback (kind, status, votes);
CREATE INDEX IF NOT EXISTS feedback_sender ON feedback (sender, created);

-- One vote per person per item (a hash of their IP address, never the address itself).
CREATE TABLE IF NOT EXISTS feedback_votes (
  item INTEGER NOT NULL,
  voter TEXT NOT NULL,
  created INTEGER NOT NULL,
  PRIMARY KEY (item, voter)
);

-- Every license key issued (only a hash of the key is kept), for support: who has one and where it came from.
CREATE TABLE IF NOT EXISTS licenses (
  key_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  product TEXT NOT NULL,
  source TEXT NOT NULL,   -- purchase | manual
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS licenses_email ON licenses (email);
CREATE TABLE IF NOT EXISTS user_keys (
  user_id TEXT PRIMARY KEY,
  pub TEXT NOT NULL,            -- the account's ECDH P-256 public key (JWK)
  updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  rev INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS share_members (
  share_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  perm TEXT NOT NULL,           -- owner | edit | view
  wrapped TEXT NOT NULL,        -- the list's key, wrapped for this member
  status TEXT NOT NULL DEFAULT 'pending', -- pending | accepted
  invited_by TEXT NOT NULL,
  created INTEGER NOT NULL,
  PRIMARY KEY (share_id, user_id)
);
CREATE INDEX IF NOT EXISTS share_members_user ON share_members (user_id);
