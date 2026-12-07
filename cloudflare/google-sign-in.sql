CREATE TABLE IF NOT EXISTS google_sign_in_challenges (
  nonce TEXT PRIMARY KEY NOT NULL,
  origin TEXT NOT NULL,
  session_hash TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS google_sign_in_challenges_expiry ON google_sign_in_challenges(expires);

CREATE TABLE IF NOT EXISTS google_identities (
  subject TEXT PRIMARY KEY NOT NULL,
  username TEXT NOT NULL,
  account_salt TEXT NOT NULL,
  UNIQUE(username, account_salt)
);
