CREATE TABLE IF NOT EXISTS responses (
  subject TEXT PRIMARY KEY NOT NULL CHECK(length(subject)=64 AND subject NOT GLOB '*[^a-f0-9]*'),
  submission_id TEXT NOT NULL CHECK(length(submission_id)=36),
  created_at INTEGER NOT NULL CHECK(created_at > 0),
  payload TEXT NOT NULL CHECK(length(payload)<=16384 AND json_valid(payload))
) STRICT;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS responses_creation ON responses (created_at);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS revocations (
  subject TEXT PRIMARY KEY NOT NULL CHECK(length(subject)=64 AND subject NOT GLOB '*[^a-f0-9]*'),
  revoked_at INTEGER NOT NULL CHECK(revoked_at > 0)
) STRICT;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS revocations_time ON revocations (revoked_at);
