-- Shared task lists (Prodify Cloud accounts only). Each account has a public key (the private half stays encrypted in
-- its own data); a shared list has its own random key, given to each member wrapped with that member's public key, so
-- the server never sees it. The list itself is one encrypted object in R2 (shares/<id>), versioned by rev.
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
