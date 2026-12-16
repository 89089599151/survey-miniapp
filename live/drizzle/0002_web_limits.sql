CREATE TABLE IF NOT EXISTS web_limits (
  bucket TEXT PRIMARY KEY NOT NULL,
  expires INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS web_limits_expires ON web_limits(expires);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS web_revocations (
  subject TEXT PRIMARY KEY NOT NULL,
  revoked_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS web_revocations_time ON web_revocations(revoked_at);
