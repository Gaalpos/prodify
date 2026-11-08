-- Bug reports and feature requests from the website. Run once on an existing database: npm run db:migrate:remote
-- Nothing here is encrypted: it's what people chose to send in public. The email (optional) and the sender's
-- hashed address are never shown; they're for replying and for limiting spam.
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
