-- Paid plans and theme licenses. Run once on an existing database: npm run db:migrate:remote
ALTER TABLE users ADD COLUMN plan_until INTEGER NOT NULL DEFAULT 0;  -- when the paid period ends (0: no end / free)
ALTER TABLE users ADD COLUMN billing TEXT;                            -- the payment provider's customer/subscription ids (JSON)
ALTER TABLE users ADD COLUMN themes INTEGER NOT NULL DEFAULT 0;       -- custom themes bought (also included with Plus and Pro)
UPDATE users SET plan = 'plus' WHERE plan = 'basic';                 -- Basic is now called Plus

-- Every license key issued (only a hash of the key is kept), for support: who has one and where it came from.
CREATE TABLE IF NOT EXISTS licenses (
  key_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  product TEXT NOT NULL,
  source TEXT NOT NULL,   -- purchase | manual
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS licenses_email ON licenses (email);
